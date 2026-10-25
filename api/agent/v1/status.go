// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package agentv1

// DecommissionedStatus is the message of the PermissionDenied status the
// control plane refuses an Agent with once its Host was removed. An Agent
// that gets it cleans up as for Decommission; no other refusal makes it
// delete anything.
const DecommissionedStatus = "host is decommissioned"
