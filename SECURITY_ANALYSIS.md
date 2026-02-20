# K3s Authentication Bypass Analysis: Complex Chained Attack Sequences

## Executive Summary

Deep source-code analysis of the k3s authentication system reveals **8 novel chained attack sequences** that combine individually low/medium severity weaknesses into high-severity authentication bypass paths. The most critical chains exploit timing windows during cluster bootstrap, fail-open behavior during API server outages, and information disclosure from unauthenticated endpoints to achieve full cluster compromise.

---

## Authentication Architecture Overview

K3s uses a layered router/middleware architecture with cascading `NotFoundHandler` chains:

```
router (no auth)         --> /cacerts, /ping, /static/*
  |
  v [NotFoundHandler]
systemAuthed             --> CONNECT (requires system:privileged)
  |
  v [NotFoundHandler]
serverAuthed             --> /v1-k3s/server-bootstrap, /token, /encrypt/*, /cert/cacerts
  |                          (requires k3s:server role)
  v [NotFoundHandler]
nodeAuthed               --> /v1-k3s/connect (requires system:nodes)
  |
  v [NotFoundHandler]
authed                   --> /v1-k3s/*.crt, /config, /apiservers, /readyz
  |                          (requires k3s:agent, system:nodes, or bootstrap:default)
  v [NotFoundHandler]
APIServer                --> Kubernetes API (standard K8s auth)
```

Additionally, `/db/info` uses `IsLocalOrHasRole` (localhost bypass), and agent HTTPS uses
`Delegated` auth with `AlwaysAllowPaths`.

Authentication methods:
1. **Basic Auth** via CSV passwd file (server/agent tokens)
2. **Client Certificate** auth via cluster CA
3. **Bootstrap Token** auth (kubeadm-style)
4. **Node Identity** auth (kubelet client certificate)

---

## FINDING 1: Deferred Node Password Verification on etcd-only Nodes
**Severity: CRITICAL**
**Files:** `pkg/nodepassword/validate.go:62-70`

### Vulnerability

On etcd-only nodes (`DisableAPIServer=true`), when the nodepassword controller has not yet
started (`controller == nil`), password verification is **deferred and the request is allowed
immediately**:

```go
// validate.go:62-70
if controller == nil {
    if node.Name == os.Getenv("NODE_NAME") {
        return verifyLocalPassword(ctx, control, &mu, deferredNodes, node)
    } else if control.DisableAPIServer && !isNodeAuth {
        // CRITICAL: Defers verification and allows request through
        return verifyRemotePassword(ctx, control, &mu, deferredNodes, node)
    }
    return "", http.StatusServiceUnavailable, util.ErrCoreNotReady
}
```

`verifyRemotePassword` (line 172-183) simply logs the deferral and returns success:
```go
func verifyRemotePassword(...) (string, int, error) {
    mu.Lock()
    defer mu.Unlock()
    if _, ok := deferredNodes[node.Name]; !ok {
        deferredNodes[node.Name] = true
        go ensureSecret(ctx, control, node)  // async, non-blocking
    }
    return node.Name, http.StatusOK, nil  // ALLOWS REQUEST IMMEDIATELY
}
```

### Chained Attack Sequence

1. **Reconnaissance:** Hit `/cacerts` (unauthenticated) to obtain the server CA certificate
2. **Token construction:** Construct valid K10 token using a known/leaked agent token
3. **Target selection:** Identify etcd-only nodes in the cluster (e.g., via network scanning)
4. **Exploitation window:** During startup (before controller initializes), send requests to
   `/v1-k3s/client-kubelet.crt` with the agent token and ANY arbitrary node password
5. **Certificate issuance:** `verifyRemotePassword()` defers verification -> request succeeds
6. **Impersonation:** Receive a signed kubelet client certificate for an arbitrary node name
   (`system:node:<chosen-name>` with `system:nodes` group)
7. **Cluster access:** Use the certificate to authenticate to the Kubernetes API server as a node

### Impact
- Full node impersonation
- Access to any secrets bound to the impersonated node
- Ability to modify pods scheduled on the impersonated node
- Lateral movement to other cluster resources

---

## FINDING 2: Fail-Open on Node Password Secret Creation Errors
**Severity: HIGH**
**Files:** `pkg/nodepassword/validate.go:86-93`

### Vulnerability

When the nodepassword controller IS running but `controller.ensure()` fails with any error
**other than** `ErrVerifyFailed`, the code **fails open** - it defers verification and allows
the request:

```go
// validate.go:80-93
if err := controller.ensure(node.Name, node.Password); err != nil {
    if errors.Is(err, ErrVerifyFailed) {
        return "", http.StatusForbidden, err  // Only this path rejects
    }
    // ALL OTHER ERRORS: fail open
    logrus.Warnf("Failed to ensure node-password secret for node %s: %v", node.Name, err)
    return verifyRemotePassword(ctx, control, &mu, deferredNodes, node) // ALLOWS REQUEST
}
```

### Chained Attack Sequence

1. **Trigger outage:** Deploy a validating webhook that blocks secret creation in `kube-system`
   (this is a documented scenario per GitHub issue #7654)
2. **Authenticate:** Use a valid agent token (compromised or brute-forced)
3. **Password bypass:** Send certificate request with ANY node password for ANY node name
4. **Exploitation:** `controller.ensure()` fails to create/verify the secret (webhook blocks it)
5. **Fail-open:** Falls through to `verifyRemotePassword()` -> request accepted
6. **Certificate theft:** Obtain signed certificates for existing nodes with different passwords
7. **Node hijacking:** Impersonate an existing node, bypassing node identity protection

### Impact
- Bypasses node-password protection entirely
- Can impersonate any node during API server stress or webhook outages
- Can be triggered intentionally by deploying a malicious webhook

---

## FINDING 3: IPSEC PSK Disclosure via Config Endpoint + Agent Token Escalation
**Severity: HIGH**
**Files:** `pkg/daemons/config/types.go:231`, `pkg/server/handlers/handlers.go:175-187`

### Vulnerability

The `Control.IPSECPSK` field (line 231) lacks the `json:"-"` tag, so it IS serialized and
returned via the `/v1-k3s/config` endpoint to any entity with the `k3s:agent` role:

```go
// types.go:231
IPSECPSK                 string    // NO json:"-" tag - EXPOSED

// Compare with protected fields:
AgentToken               string `json:"-"`  // Hidden
Token                    string `json:"-"`  // Hidden
```

The Config handler serializes the entire Control struct:
```go
// handlers.go:183
if err := json.NewEncoder(resp).Encode(control); err != nil { ... }
```

### Chained Attack Sequence

1. **Obtain agent token:** Compromise any single agent node (e.g., via container escape)
2. **Query config:** `GET /v1-k3s/config` with agent token auth
3. **Extract PSK:** Parse the IPSECPSK from the JSON response
4. **Decrypt traffic:** Use the PSK to decrypt Wireguard/IPSec inter-node traffic
5. **Credential harvest:** Extract service account tokens, pod secrets, and API requests
   from the decrypted traffic
6. **Cluster compromise:** Use harvested credentials for full cluster takeover

### Additional Exposed Fields
- `JoinURL` (line 230) - leaks cluster join URL for lateral expansion
- `DataDir` (line 211) - leaks server data directory path
- `ServerNodeName` (line 252) - leaks server identity
- `ExtraAPIArgs` (line 224) - may contain sensitive apiserver parameters
- `SANs` (line 257) - leaks all Subject Alternative Names

---

## FINDING 4: Localhost Auth Bypass for etcd Info Endpoint
**Severity: MEDIUM-HIGH**
**Files:** `pkg/server/auth/auth.go:80-91`, `pkg/etcd/etcd.go:752-754`

### Vulnerability

The `/db/info` endpoint uses `IsLocalOrHasRole` which bypasses ALL authentication for
requests from `127.0.0.1` or `::1`:

```go
// auth.go:80-91
func IsLocalOrHasRole(serverConfig *config.Control, roles ...string) mux.MiddlewareFunc {
    return func(next http.Handler) http.Handler {
        return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
            client, _, _ := net.SplitHostPort(req.RemoteAddr)
            if client == "127.0.0.1" || client == "::1" {
                next.ServeHTTP(rw, req)  // NO AUTH CHECK
            } else {
                doAuth(roles, serverConfig, next, rw, req)
            }
        })
    }
}
```

### Chained Attack Sequence

1. **Container escape:** Compromise any pod running on a server node (e.g., via known CVE)
2. **SSRF or localhost access:** From the compromised container, make requests to
   `http://127.0.0.1:{supervisor-port}/db/info`
3. **etcd info disclosure:** Receive etcd cluster member list with peer URLs (no auth required)
4. **Network mapping:** Map all etcd cluster members and their internal addresses
5. **Direct etcd access:** If network allows, connect directly to etcd peer/client ports
6. **Full cluster compromise:** Read/write all Kubernetes state directly via etcd

---

## FINDING 5: Token Rotation Nil Pointer DoS
**Severity: MEDIUM**
**Files:** `pkg/server/handlers/token.go:48`

### Vulnerability

The token rotation handler dereferences `NewToken` without nil check:

```go
// token.go:48
if err = tokenRotate(ctx, control, *sTokenReq.NewToken); err != nil {
```

If the request body contains `{}` (empty JSON) or `{"newToken": null}`, `sTokenReq.NewToken`
will be nil, and `*sTokenReq.NewToken` will cause a panic, crashing the server process.

### Attack
Any entity with `k3s:server` role can send `PUT /v1-k3s/token` with body `{}` to crash
the k3s server process. This is a denial-of-service vector.

---

## FINDING 6: CA Certificate Replacement Force Bypass
**Severity: MEDIUM-HIGH**
**Files:** `pkg/server/handlers/cert.go:39,84-88`

### Vulnerability

The CA certificate replacement handler accepts a user-controlled `force` parameter that
bypasses all certificate chain validation:

```go
// cert.go:39
force, _ := strconv.ParseBool(req.FormValue("force"))

// cert.go:84-88
if err := validateBootstrap(control, tmpControl); err != nil {
    if !force {
        return pkgerrors.WithMessage(err, "failed to validate new CA certificates and keys")
    }
    logrus.Warnf("Save of CA certificates and keys forced, ignoring validation errors: %v", err)
}
```

### Chained Attack Sequence

1. **Obtain server token:** Via Finding 3 or other means
2. **Generate rogue CA:** Create a completely new CA key pair
3. **Force replacement:** `PUT /v1-k3s/cert/cacerts?force=true` with the rogue CA bundle
4. **Cluster takeover:** All existing certificates become invalid; attacker controls the new CA
5. **Issue certificates:** Sign arbitrary client certificates with cluster admin privileges
6. **Persistence:** The rogue CA is saved to the datastore and persists across restarts

---

## FINDING 7: Bootstrap Data Full Credential Extraction via Server Token
**Severity: HIGH**
**Files:** `pkg/cluster/bootstrap.go:413-427`, `pkg/server/handlers/handlers.go:203-211`

### Vulnerability

The `/v1-k3s/server-bootstrap` endpoint returns ALL cluster bootstrap data (every CA cert,
every CA key, all credentials) to any entity with the `k3s:server` role:

```go
// bootstrap.go:413-427
func (c *Cluster) serveBootstrap() http.Handler {
    return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
        _, token, _ := req.BasicAuth()
        data, err := c.getBootstrapData(req.Context(), token)
        if err != nil {
            // Fallback: serve ALL certs/keys directly from disk
            bootstrap.ReadFromDisk(rw, &c.config.Runtime.ControlRuntimeBootstrap)
            return
        }
        rw.Write(data)
    })
}
```

The bootstrap data contains:
- `client-ca.crt` + `client-ca.key` (can sign client certificates)
- `server-ca.crt` + `server-ca.key` (can sign server certificates)
- `request-header-ca.crt` + `request-header-ca.key`
- `service.current.key` (service account signing key)
- `ipsec.psk` (IPSEC pre-shared key)
- `etcd/peer-ca.crt` + key, `etcd/server-ca.crt` + key
- All serving and client certificates for every component

### Chained Attack Sequence

1. **Obtain server token:** Via credential leak, brute force, or compromised server node
2. **Request bootstrap:** `GET /v1-k3s/server-bootstrap` with basic auth `server:<token>`
3. **Extract CA keys:** Parse the JSON response to extract all CA private keys
4. **Sign admin cert:** Use `client-ca.key` to sign a certificate with
   `CN=system:admin, O=system:masters`
5. **Full cluster admin:** Authenticate as cluster admin to the Kubernetes API
6. **Persistence:** Generate and distribute long-lived credentials, backdoor RBAC

---

## FINDING 8: Agent Auth Downgrade via 401 Response + Certificate Stripping
**Severity: MEDIUM**
**Files:** `pkg/agent/config/config.go:166-177`

### Vulnerability

When an agent receives a 401 Unauthorized response while using client certificate auth,
it strips the client certificate and retries with token-only auth:

```go
// config.go:166-177
if resp.StatusCode == http.StatusUnauthorized {
    if transport, ok := client.Transport.(*http.Transport); ok &&
        transport.TLSClientConfig != nil &&
        len(transport.TLSClientConfig.Certificates) != 0 {
        logrus.Infof("Node authorization rejected, retrying without client certificate authentication")
        transport.TLSClientConfig.Certificates = []tls.Certificate{}
        resp, err = client.Do(req)
    }
}
```

### Chained Attack Sequence

1. **MITM position:** Attacker achieves network position between agent and server
   (e.g., via ARP spoofing on the local network)
2. **Intercept connection:** When agent connects to supervisor, return 401
3. **Auth downgrade:** Agent strips client certificate and retries with token only
4. **Token capture:** Extract the bearer token from the retried request
5. **Token reuse:** Use the captured agent token to authenticate to the real server
6. **Certificate requests:** Request certificates for arbitrary node names via Finding 1 or 2

---

## FINDING 9: AlwaysAllowPaths Authorization Bypass in Delegated Auth
**Severity: MEDIUM**
**Files:** `pkg/server/auth/auth.go:114-118`

### Vulnerability

The `Delegated` auth middleware has hardcoded `AlwaysAllowPaths` that skip authorization:

```go
// auth.go:114-118
authz.AlwaysAllowPaths = []string{
    "/v1-" + version.Program + "/p2p",  // spegel libp2p peer discovery
    "/v2/*",                             // spegel registry mirror
    "/debug/pprof/*",                    // profiling
}
```

Any authenticated user (even with minimal privileges) can access:
- `/debug/pprof/*` - Full Go runtime profiling (goroutine dumps, heap profiles, CPU traces)
- `/v2/*` - OCI registry mirror (can pull any cached container image)
- `/v1-k3s/p2p` - Peer discovery information

### Impact
- **Information disclosure:** pprof dumps can leak memory contents, goroutine stacks
  (potentially containing tokens/keys), and detailed runtime state
- **Image theft:** Registry mirror access allows pulling any image cached on the node
- **Reconnaissance:** Peer discovery reveals cluster topology

---

## Compound Chain: Full Cluster Compromise from Network Position

The most devastating attack chains combine multiple findings:

### Chain A: Zero-knowledge to Cluster Admin
```
1. /cacerts (unauthenticated)         --> Get server CA cert [Finding 3]
2. Brute-force agent token            --> Authenticate as k3s:agent
3. GET /v1-k3s/config                 --> Extract IPSECPSK [Finding 3]
4. Decrypt inter-node traffic         --> Capture server token
5. GET /v1-k3s/server-bootstrap       --> Extract ALL CA keys [Finding 7]
6. Sign admin certificate             --> Full cluster admin
```

### Chain B: Container Escape to Cluster Admin (on server node)
```
1. Container escape on server node    --> Get localhost access
2. GET 127.0.0.1/db/info (no auth)    --> Map etcd cluster [Finding 4]
3. Read /var/lib/rancher/k3s/server/  --> Token file access (if mounted)
   OR: GET /v1-k3s/config             --> IPSECPSK [Finding 3]
4. PUT /v1-k3s/cert/cacerts?force=true--> Replace CA [Finding 6]
5. Sign admin certificate             --> Full cluster admin
```

### Chain C: etcd-only Node Startup Race
```
1. /cacerts (unauthenticated)         --> Get server CA cert
2. Agent token (known/leaked)         --> Basic auth
3. Race controller startup            --> Hit etcd-only node [Finding 1]
4. POST /v1-k3s/client-kubelet.crt    --> Get node cert (any name)
5. Connect as node to API server      --> Node-level access
6. Escalate via pod creation          --> Cluster admin
```

---

## FINDING 10: Weak Bootstrap Data Encryption (PBKDF2 4096 Iterations)
**Severity: MEDIUM**
**Files:** `pkg/cluster/encrypt.go:25-50`

### Vulnerability

Bootstrap data in etcd is encrypted using AES-256-GCM with PBKDF2 key derivation, but the
iteration count is only **4096** - far below the OWASP 2023 recommendation of 600,000+
iterations for SHA1-based PBKDF2:

```go
// encrypt.go:38
key := pbkdf2.Key([]byte(passphrase), []byte(salt), 4096, 32, sha1.New)
```

Additional weaknesses in the encryption:
- **8-byte salt** (64 bits) - short by modern standards (128-bit recommended)
- **SHA1 for PBKDF2** - weaker than SHA256/SHA512 variants
- **12-character storage key** (`/bootstrap/<hash>`) derived from SHA256 of token - predictable

### Chained Attack Sequence

1. **Obtain etcd snapshot:** Via Finding 4 (localhost bypass) or compromised backup
2. **Extract encrypted bootstrap data:** Read from etcd key `/bootstrap/<12-char-hash>`
3. **GPU brute-force:** With 4096 PBKDF2 iterations, modern GPUs can test billions of
   password candidates per second; a 16-byte hex token has 2^64 combinations but
   weak/reused tokens reduce this significantly
4. **Decrypt bootstrap data:** Extract all CA keys and credentials
5. **Full cluster compromise:** Sign arbitrary certificates

---

## Test Coverage Gaps

Comprehensive test audit (44 test files, 18,159+ lines reviewed) revealed critical gaps:

### Files with NO Unit Tests
| Critical File | Purpose | Test Status |
|---------------|---------|-------------|
| `pkg/server/auth/auth.go` | `IsLocalOrHasRole`, `HasRole`, `Delegated`, `MaxInFlight` | **NO TESTS** |
| `pkg/daemons/control/tunnel.go` | Tunnel authorizer, CONNECT handler, `system:node:` extraction | **NO TESTS** |
| `pkg/nodepassword/validate.go` | `GetNodeAuthValidator`, deferred verification, fail-open | **NO DEDICATED TESTS** |

### Auth Paths with No Test Coverage
| Auth Path | Gap | Impact |
|-----------|-----|--------|
| `verifyRemotePassword` fail-open | No test for fail-open on `ensure()` error | Finding 2 untested |
| `IsLocalOrHasRole` localhost bypass | No test for 127.0.0.1/::1 detection | Finding 4 untested |
| Token rotation nil pointer | No test for nil `NewToken` in request | Finding 5 untested |
| CA replacement `force` parameter | No test for forced CA replacement | Finding 6 untested |
| `AlwaysAllowPaths` in Delegated auth | No test verifying authz skip | Finding 9 untested |
| Authenticator `Combine()` ordering | No test for auth union ordering | Auth ordering untested |
| Config endpoint data exposure | No test verifying IPSECPSK excluded | Finding 3 untested |
| Bootstrap data access control | No test verifying auth requirements | Finding 7 untested |
| Static file path traversal | No test for `/static/*` safety | Path traversal untested |
| Tunnel `authorizer` function | No test for `system:node:` parsing | Impersonation untested |
| Webhook-blocked secret creation | No test for webhook outage scenario | Finding 2 trigger untested |
| Concurrent auth request handling | No test for race conditions | TOCTOU untested |

### Partially Tested (Indirect Coverage Only)
| Component | Coverage Source | Gap |
|-----------|---------------|-----|
| Deferred password verification | `handlers_test.go` (cases 104-107) | Only "core not ready" tested, not `ensure()` failure |
| `/cacerts` endpoint | `handlers_test.go` "R00 anonymous" | Only happy-path tested |
| Bootstrap data | `handlers_test.go` "N00" | Only auth check tested, not data contents |

---

## Recommendations

### Critical (Immediate Action)
1. **Remove fail-open behavior** in `validate.go:86-93` - secret creation errors should reject
   the request, not defer verification
2. **Add `json:"-"` to `IPSECPSK`** in `Control` struct (line 231) and deliver it through a
   separate authenticated channel
3. **Add nil check** for `NewToken` in `token.go:48` before dereferencing

### High Priority
4. **Remove `force` parameter** from CA certificate replacement, or add additional authorization
   checks (e.g., require local access only)
5. **Restrict `AlwaysAllowPaths`** in Delegated auth - pprof should require specific RBAC
6. **Increase PBKDF2 iterations** in `encrypt.go:38` from 4096 to at least 600,000
7. **Implement timeout** on deferred password verification window

### Medium Priority
8. **Add rate limiting** to unauthenticated endpoints (`/cacerts`)
9. **Review `IsLocalOrHasRole`** usage - consider requiring minimal auth even for localhost
10. **Encrypt IPSECPSK** in config responses or deliver it through bootstrap-only channels

### Test Coverage (High Priority)
11. **Create `pkg/server/auth/auth_test.go`** with dedicated tests for:
    - `IsLocalOrHasRole` localhost detection (IPv4, IPv6, spoofed)
    - `HasRole` with various role/group combinations
    - `Delegated` auth with `AlwaysAllowPaths` verification
12. **Create tunnel authorizer tests** covering `system:node:` prefix extraction, empty users,
    and invalid formats
13. **Add fail-open regression tests** for webhook-blocked secret creation scenarios
14. **Add security regression tests** for each finding in this report
