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

// SSM is a client for one managed inbound's SSM API endpoint. It is always
// on 127.0.0.1, because the SSM API has no authentication.
type SSM struct {
	Port uint32
	Path string // e.g. "/ingress-r1"
}

type SSMUser struct {
	Username      string `json:"username"`
	UPSK          string `json:"uPSK,omitempty"`
	RouteTag      string `json:"routeTag,omitempty"` // Chantey: the route a shared listener's user reaches
	UplinkBytes   int64  `json:"uplinkBytes,omitempty"`
	DownlinkBytes int64  `json:"downlinkBytes,omitempty"`
}

// hasKey says whether the user has this key, as far as the engine tells.
func (u SSMUser) hasKey(key string) bool { return u.UPSK == key || u.UPSK == "" }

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

// Add adds a user. routeTag, on a shared listener, is the tag its
// connections take once it has logged in; empty adds none.
func (s SSM) Add(ctx context.Context, name, psk, routeTag string) error {
	return s.do(ctx, http.MethodPost, "/users", SSMUser{Username: name, UPSK: psk, RouteTag: routeTag}, nil)
}

// Update changes a user's key, and its route tag unless routeTag is empty.
// The counters are kept.
func (s SSM) Update(ctx context.Context, name, psk, routeTag string) error {
	return s.do(ctx, http.MethodPut, "/users/"+name, SSMUser{Username: name, UPSK: psk, RouteTag: routeTag}, nil)
}

// Untag changes a user's key and takes its route tag away.
func (s SSM) Untag(ctx context.Context, name, psk string) error {
	return s.do(ctx, http.MethodPut, "/users/"+name, map[string]string{"uPSK": psk, "routeTag": ""}, nil)
}

func (s SSM) Delete(ctx context.Context, name string) error {
	err := s.do(ctx, http.MethodDelete, "/users/"+name, nil, nil)
	if errors.Is(err, ErrSSMNotFound) {
		return nil
	}
	return err
}

// SSMStats is GET /server/v1/stats: per-user cumulative bytes since the user
// was added (decrypted payload, both directions).
type SSMStats struct {
	UplinkBytes   int64     `json:"uplinkBytes"`
	DownlinkBytes int64     `json:"downlinkBytes"`
	Users         []SSMUser `json:"users"`
}

// Stats reads the counters. It never asks for clearing, so the counters stay
// cumulative.
func (s SSM) Stats(ctx context.Context) (SSMStats, error) {
	var v SSMStats
	err := s.do(ctx, http.MethodGet, "/stats", nil, &v)
	return v, err
}

// API is a minimal client for the sing-box API Service. It only knows method
// paths and field numbers and imports no sing-box code, which is under the GPL.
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
// reload or restart and is the usage epoch.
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

// ConnEvent is one entry of the API Service connection stream.
type ConnEvent struct {
	Type      int // 0 new, 1 update, 2 closed
	ID        string
	Conn      *ConnInfo // set on new and closed
	UpDelta   int64     // update: bytes since the previous update
	DownDelta int64
}

// ConnInfo is the part of a tracked connection the Agent uses.
type ConnInfo struct {
	ID            string
	Inbound       string
	Source        string // "address:port" of the client
	Destination   string
	User          string // the SSM username, i.e. the credential ID
	CreatedAt     int64  // Unix milliseconds
	UplinkTotal   int64
	DownlinkTotal int64
}

// SubscribeConnections follows the connection stream with the given update
// interval and calls fn for every event, until the stream or ctx ends. reset
// is called when the engine starts a fresh listing.
func (a API) SubscribeConnections(ctx context.Context, interval time.Duration, fn func(ConnEvent), reset func()) error {
	cc, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", a.Port),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(rawCodec{})))
	if err != nil {
		return err
	}
	defer cc.Close()
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+a.Secret)
	st, err := cc.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, startedService+"SubscribeConnections")
	if err != nil {
		return err
	}
	req := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), uint64(interval))
	if err := st.SendMsg(&req); err != nil {
		return err
	}
	if err := st.CloseSend(); err != nil {
		return err
	}
	for {
		var msg []byte
		if err := st.RecvMsg(&msg); err != nil {
			return err
		}
		// A reset comes with the full listing in the same message, so it is
		// applied before that message's events.
		fields(msg, func(num protowire.Number, val uint64, _ []byte) {
			if num == 2 && val != 0 && reset != nil {
				reset()
			}
		})
		fields(msg, func(num protowire.Number, _ uint64, b []byte) {
			if num == 1 {
				fn(parseEvent(b))
			}
		})
	}
}

func parseEvent(b []byte) ConnEvent {
	var ev ConnEvent
	fields(b, func(num protowire.Number, val uint64, s []byte) {
		switch num {
		case 1:
			ev.Type = int(val)
		case 2:
			ev.ID = string(s)
		case 3:
			c := parseConn(s)
			ev.Conn = &c
		case 4:
			ev.UpDelta = int64(val)
		case 5:
			ev.DownDelta = int64(val)
		}
	})
	if ev.Conn != nil && ev.ID == "" {
		ev.ID = ev.Conn.ID
	}
	return ev
}

func parseConn(b []byte) ConnInfo {
	var c ConnInfo
	fields(b, func(num protowire.Number, val uint64, s []byte) {
		switch num {
		case 1:
			c.ID = string(s)
		case 2:
			c.Inbound = string(s)
		case 6:
			c.Source = string(s)
		case 7:
			c.Destination = string(s)
		case 10:
			c.User = string(s)
		case 12:
			c.CreatedAt = int64(val)
		case 16:
			c.UplinkTotal = int64(val)
		case 17:
			c.DownlinkTotal = int64(val)
		}
	})
	return c
}

// fields walks one protobuf message; val is set for varints, b for
// length-delimited fields.
func fields(msg []byte, fn func(num protowire.Number, val uint64, b []byte)) {
	for len(msg) > 0 {
		num, typ, n := protowire.ConsumeTag(msg)
		if n < 0 {
			return
		}
		msg = msg[n:]
		switch typ {
		case protowire.VarintType:
			v, m := protowire.ConsumeVarint(msg)
			if m < 0 {
				return
			}
			fn(num, v, nil)
			msg = msg[m:]
		case protowire.BytesType:
			v, m := protowire.ConsumeBytes(msg)
			if m < 0 {
				return
			}
			fn(num, 0, v)
			msg = msg[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, msg)
			if m < 0 {
				return
			}
			msg = msg[m:]
		}
	}
}
