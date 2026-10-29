# OpenBao server for GAI secrets. Reachable only on the internal Docker network.
storage "raft" {
  path    = "/openbao/file"
  node_id = "gai-openbao"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  # Traffic stays on the private Docker network; TLS is added with the HTTPS proxy in a later release.
  tls_disable = 1
}

api_addr     = "http://127.0.0.1:8200"
cluster_addr = "http://127.0.0.1:8201"
# The web UI is reached only through an SSH or VS Code tunnel: the port is published on
# 127.0.0.1 only (docker-compose.yml). How-to 01, D3a.
ui           = true
disable_mlock = true
