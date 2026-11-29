# OpenBao write-only policy for GAI Portal API (WP-10 T11).
# Allows creating or updating ticketing integration credentials ONLY.
# Explicitly omits read, list, and delete so the API cannot retrieve stored secrets.
path "secret/data/gai/creds/ticketing-*" {
  capabilities = ["create", "update"]
}
