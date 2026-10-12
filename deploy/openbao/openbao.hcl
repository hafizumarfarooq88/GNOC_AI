# OpenBao server for GAI secrets. Reachable only on the internal Docker network.
storage "file" {
  path = "/openbao/file"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  # Traffic stays on the private Docker network; TLS is added with the HTTPS proxy in a later release.
  tls_disable = 1
}

api_addr     = "http://openbao:8200"
ui           = false
disable_mlock = true
