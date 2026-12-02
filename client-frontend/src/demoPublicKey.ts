// This marker only satisfies the registration endpoint's non-empty []byte check.
// It is not a WireGuard public key and must be replaced by real client key provisioning.
export function getDemoPublicKey(): string {
  return btoa('GHOSTWIRE_DEMO_ONLY_NOT_A_WIREGUARD_KEY');
}