# Key Rotation & Compromise Blast Radius (v3.1.0)

## Implemented in code

### LocalKeyProvider (dev/local scope)
- **Automatic/scheduled rotation**: `rotationIntervalSec` option.
- **Manual rotation**: `rotateKeyset()`.
- **Dual-decrypt grace window**: previous keyset remains available for decrypt until retired/killed.
- **Kid kill-switch**: `killKid(kid)` disables decrypt for a compromised/retired key id.
- **Rotation metadata**: `getRotationMetadata()` returns active/previous/disabled/history.
- **Audit callback**: `onAudit` receives `rotation` and `kill_kid` events.

```ts
import { LocalKeyProvider } from "crypto-secure/server";

const provider = new LocalKeyProvider({
  keysetTtlSec: 3600,
  rotationIntervalSec: 3600,
  onAudit: (e) => console.log("[key-rotation]", e),
});

// emergency response
// provider.killKid("<kid>");
// provider.rotateKeyset();
console.log(provider.getRotationMetadata());
```

### Middleware behavior
- Requests bound to stale keyset are rejected with `E_STALE_KID` (client should refetch keys/re-handshake).
- Session/keyset ids (`kid`) are validated and bound in protocol flow.

## KMS providers (Vault/GCP)

- Vault/GCP providers keep key operations in KMS-backed flows (no raw local PEM workflow in production path).
- Cloud key rotation scheduling/automation is managed by your KMS/IaC/ops process (external infra responsibility).
- Use provider/key versioning policies and monitor audit events.

## Recommended response playbook

1. **Detect compromise** (audit/log/KMS alert).
2. **Kill/disable affected kid** (local provider) or disable key version in KMS.
3. **Rotate keyset/key version**.
4. **Force clients to re-handshake** (expected on stale key errors).
5. **Review audit logs** for replay/auth/rate-limit anomalies.
