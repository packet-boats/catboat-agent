// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package singbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protowire"
)

// SSM is a client for one managed inbound's SSM API endpoint (always on
// 127.0.0.1, design 4.5 invariant 6). The SSM API has no authentication.
type SSM struct {
	Port uint32
	Path string // e.g. "/ingress-r1"
}

type SSMUser struct {
	Username      string `json:"username"`
	UPSK          string `json:"uPSK,omitempty"`
	UplinkBytes   int64  `json:"uplinkBytes,omitempty"`
	DownlinkBytes int64  `json:"downlinkBytes,omitempty"`
}

var ErrSSMNotFound = errors.New("ssm: user not found")

var ssmHTTP = &http.Client{Timeout: 5 * time.Second}

func (s SSM) base() string {
	p := s.Path
	if p == "/" {
		p = ""
	}
	return fmt.Sprintf("http://127.0.0.1:%d%s/server/v1", s.Port, p)
}

func (s SSM) do(ctx context.Context, method, path string, body any, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.base()+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := ssmHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound {
		return ErrSSMNotFound
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("ssm %s %s: %d %s", method, path, resp.StatusCode, bytes.TrimSpace(b))
	}
	if out != nil && len(b) > 0 {
		return json.Unmarshal(b, out)
	}
	return nil
}

// Ready reports whether the endpoint answers.
func (s SSM) Ready(ctx context.Context) bool {
	_, err := s.Users(ctx)
	return err == nil
}

func (s SSM) Users(ctx context.Context) ([]SSMUser, error) {
	var v struct {
		Users []SSMUser `json:"users"`
	}
	err := s.do(ctx, http.MethodGet, "/users", nil, &v)
	return v.Users, err
}

func (s SSM) Add(ctx context.Context, name, psk string) error {
	return s.do(ctx, http.MethodPost, "/users", SSMUser{Username: name, UPSK: psk}, nil)
}

// Update changes a user's key. The counters are kept (sing-box source; not
// yet tested, see design 7.3 rule 10).
func (s SSM) Update(ctx context.Context, name, psk string) error {
	return s.do(ctx, http.MethodPut, "/users/"+name, SSMUser{Username: name, UPSK: psk}, nil)
}

func (s SSM) Delete(ctx context.Context, name string) error {
	err := s.do(ctx, http.MethodDelete, "/users/"+name, nil, nil)
	if errors.Is(err, ErrSSMNotFound) {
		return nil
	}
	return err
}

// Sync makes the endpoint's users equal to want (name -> uPSK). Users that are
// already present with the same key are left alone, because deleting and
// re-adding a user resets its counters (design 7.3 rule 10).
func (s SSM) Sync(ctx context.Context, want map[string]string) error {
	have, err := s.Users(ctx)
	if err != nil {
		return err
	}
	present := map[string]string{}
	for _, u := range have {
		present[u.Username] = u.UPSK
	}
	for name, psk := range want {
		cur, ok := present[name]
		switch {
		case !ok:
			if err := s.Add(ctx, name, psk); err != nil {
				return err
			}
		case cur != "" && cur != psk:
			if err := s.Update(ctx, name, psk); err != nil {
				return err
			}
		}
	}
	for name := range present {
		if _, ok := want[name]; !ok {
			if err := s.Delete(ctx, name); err != nil {
				return err
			}
		}
	}
	return nil
}

// API is a minimal client for the sing-box API Service. It only knows method
// paths and field numbers and imports no sing-box code (decision 24).
type API struct {
	Port   uint32
	Secret string
}

type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) { return *(v.(*[]byte)), nil }
func (rawCodec) Unmarshal(data []byte, v any) error {
	p := v.(*[]byte)
	*p = append((*p)[:0], data...)
	return nil
}
func (rawCodec) Name() string { return "proto" }

const startedService = "/daemon.StartedService/"

func (a API) invoke(ctx context.Context, method string, in []byte) ([]byte, error) {
	cc, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", a.Port),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(rawCodec{})))
	if err != nil {
		return nil, err
	}
	defer cc.Close()
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+a.Secret)
	out := []byte{}
	if err := cc.Invoke(ctx, startedService+method, &in, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// StartedAt returns GetStartedAt in Unix milliseconds. It changes on every
// reload or restart and is the usage epoch (design 7.3).
func (a API) StartedAt(ctx context.Context) (int64, error) {
	out, err := a.invoke(ctx, "GetStartedAt", []byte{})
	if err != nil {
		return 0, err
	}
	var v int64
	for len(out) > 0 {
		num, typ, n := protowire.ConsumeTag(out)
		if n < 0 {
			return 0, errors.New("api: bad response")
		}
		out = out[n:]
		if typ != protowire.VarintType {
			m := protowire.ConsumeFieldValue(num, typ, out)
			if m < 0 {
				return 0, errors.New("api: bad response")
			}
			out = out[m:]
			continue
		}
		val, m := protowire.ConsumeVarint(out)
		if m < 0 {
			return 0, errors.New("api: bad response")
		}
		out = out[m:]
		if num == 1 {
			v = int64(val)
		}
	}
	return v, nil
}

// CloseConnection closes one tracked connection.
func (a API) CloseConnection(ctx context.Context, id string) error {
	in := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), id)
	_, err := a.invoke(ctx, "CloseConnection", in)
	return err
}
