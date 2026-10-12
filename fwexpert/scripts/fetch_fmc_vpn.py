#!/usr/bin/env python3
import argparse
import getpass
import sys
import json
import time
import requests
import urllib3

class FmcClient:
    def __init__(self, host, username, password, port=443, verify=True):
        """
        verify controls TLS certificate validation:
          - True (default): validate against the system CA store.
          - a string path: validate against a specific CA bundle (--ca-bundle).
          - False: disable validation entirely (--insecure). Only for lab/self-signed FMCs.
        """
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.verify = verify
        self.base_url = f"https://{host}:{port}"
        self.token = None
        self.refresh_token = None
        self.token_time = None
        self.domain_uuid = None

        if self.verify is False:
            # Only suppress the InsecureRequestWarning when THIS instance actually opted into
            # --insecure mode. Suppressing it unconditionally at module import time (the previous
            # behavior) silently disabled the warning for every other module/thread in the same
            # Python process, even ones that never touch an insecure connection.
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            print("Warning: TLS certificate verification is DISABLED (--insecure). "
                  "Traffic to the FMC could be intercepted. Use --ca-bundle for production.",
                  file=sys.stderr)

    def authenticate(self):
        url = f"{self.base_url}/api/fmc_platform/v1/auth/generatetoken"
        print(f"Authenticating to FMC at {self.base_url}...")
        try:
            response = requests.post(
                url,
                auth=(self.username, self.password),
                verify=self.verify,
                timeout=15
            )
            response.raise_for_status()

            self.token = response.headers.get("X-auth-access-token")
            self.refresh_token = response.headers.get("X-auth-refresh-token")
            # Domain UUID can be parsed from headers or body
            self.domain_uuid = response.headers.get("DOMAIN_UUID")
            if not self.domain_uuid and response.json().get("domains"):
                self.domain_uuid = response.json()["domains"][0]["uuid"]

            if not self.token or not self.domain_uuid:
                print("Authentication succeeded but failed to extract token or Domain UUID.", file=sys.stderr)
                return False

            self.token_time = time.time()
            # Security: clear credentials from memory now that we have a token
            self.password = None
            self.username = None

            print(f"Successfully authenticated. Domain UUID: {self.domain_uuid}")
            return True
        except Exception as e:
            print(f"FMC authentication error: {e}", file=sys.stderr)
            return False

    def _get_headers(self):
        return {
            "X-auth-access-token": self.token,
            "Content-Type": "application/json"
        }

    def _refresh_token_if_needed(self):
        """Refresh FMC auth token before it expires (30 min lifetime, refresh at 25 min)."""
        if not self.token_time:
            return
        elapsed = time.time() - self.token_time
        if elapsed < 1500:  # 25 minutes
            return
        print("Refreshing FMC auth token (approaching 30-min expiry)...")
        try:
            url = f"{self.base_url}/api/fmc_platform/v1/auth/refreshtoken"
            headers = {
                "X-auth-access-token": self.token,
                "X-auth-refresh-token": self.refresh_token
            }
            response = requests.post(url, headers=headers, verify=self.verify, timeout=15)
            response.raise_for_status()
            self.token = response.headers.get("X-auth-access-token")
            self.refresh_token = response.headers.get("X-auth-refresh-token")
            self.token_time = time.time()
            print("Token refreshed successfully.")
        except Exception as e:
            print(f"Warning: Token refresh failed: {e}. Credentials were already cleared; "
                  f"re-run the script if subsequent calls start failing with 401.", file=sys.stderr)

    def _request_with_retry(self, method, url, max_retries=5, **kwargs):
        """Execute an HTTP request with exponential backoff on 429/503/connection errors."""
        self._refresh_token_if_needed()
        for attempt in range(max_retries):
            try:
                response = method(url, headers=self._get_headers(), verify=self.verify, **kwargs)
                if response.status_code in (429, 503):
                    retry_after = response.headers.get("Retry-After")
                    if retry_after:
                        wait = int(retry_after)
                    else:
                        wait = min(2 ** attempt * 2, 60)  # 2, 4, 8, 16, 32 sec
                    print(f"Rate-limited ({response.status_code}). Retrying in {wait}s "
                          f"(attempt {attempt+1}/{max_retries})...", file=sys.stderr)
                    time.sleep(wait)
                    continue
                return response
            except requests.exceptions.ConnectionError as e:
                wait = min(2 ** attempt * 2, 60)
                print(f"Connection error: {e}. Retrying in {wait}s "
                      f"(attempt {attempt+1}/{max_retries})...", file=sys.stderr)
                time.sleep(wait)
        # Final attempt without catching, so the caller sees the real failure
        return method(url, headers=self._get_headers(), verify=self.verify, **kwargs)

    def get_api(self, path):
        url = f"{self.base_url}{path}"
        try:
            response = self._request_with_retry(requests.get, url, timeout=15)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            print(f"Error fetching API path {path}: {e}", file=sys.stderr)
            return None

    def fetch_vpn_topologies(self):
        path = f"/api/fmc_config/v1/domain/{self.domain_uuid}/policy/ftds2svpns"
        response = self.get_api(path)
        if not response or "items" not in response:
            return []
        return response["items"]

    def fetch_topology_details(self, topology_uuid):
        path = f"/api/fmc_config/v1/domain/{self.domain_uuid}/policy/ftds2svpns/{topology_uuid}"
        return self.get_api(path)

    def fetch_topology_endpoints(self, topology_uuid):
        path = f"/api/fmc_config/v1/domain/{self.domain_uuid}/policy/ftds2svpns/{topology_uuid}/endpoints"
        response = self.get_api(path)
        if not response or "items" not in response:
            return []
        return response["items"]

    def resolve_object(self, obj_type, obj_uuid):
        # Maps network object endpoints
        # Type can be: networks, hosts, ranges, networkgroups
        path = f"/api/fmc_config/v1/domain/{self.domain_uuid}/object/{obj_type}/{obj_uuid}"
        return self.get_api(path)

def crawl_fmc_vpn(host, username, password, port=443, verify=True):
    client = FmcClient(host, username, password, port, verify=verify)
    if not client.authenticate():
        return None

    topologies = client.fetch_vpn_topologies()
    print(f"Found {len(topologies)} VPN topologies.")

    vpn_db = []

    for topo in topologies:
        topo_uuid = topo["uuid"]
        topo_name = topo["name"]
        print(f"Retrieving details for VPN Topology: {topo_name}...")

        details = client.fetch_topology_details(topo_uuid)
        endpoints = client.fetch_topology_endpoints(topo_uuid)

        topo_entry = {
            "topology_uuid": topo_uuid,
            "topology_name": topo_name,
            "topology_type": details.get("topologyType") if details else "UNKNOWN",
            "ike_settings": details.get("ikeSettings") if details else {},
            "ipsec_settings": details.get("ipsecSettings") if details else {},
            "endpoints": []
        }

        for ep in endpoints:
            ep_uuid = ep["uuid"]
            ep_details = client.get_api(f"/api/fmc_config/v1/domain/{client.domain_uuid}/policy/ftds2svpns/{topo_uuid}/endpoints/{ep_uuid}")

            if not ep_details:
                continue

            # Parse device and networks
            device_ref = ep_details.get("deviceConnection", {})
            protected_networks = ep_details.get("protectedNetworks", {}).get("objects", [])

            resolved_networks = []
            for net in protected_networks:
                net_type = net.get("type", "").lower()
                net_uuid = net.get("uuid")
                # Normalize types to fetch correct API path
                endpoint_map = {
                    "network": "networks",
                    "host": "hosts",
                    "range": "ranges",
                    "networkgroup": "networkgroups"
                }
                api_type = endpoint_map.get(net_type, "networks")
                obj_details = client.resolve_object(api_type, net_uuid)

                if obj_details:
                    resolved_networks.append(obj_details)
                else:
                    resolved_networks.append(net)

            topo_entry["endpoints"].append({
                "endpoint_uuid": ep_uuid,
                "device_name": device_ref.get("name"),
                "device_uuid": device_ref.get("uuid"),
                "peer_ip": ep_details.get("peerAddress"),
                "interface": ep_details.get("interface", {}).get("name"),
                "protected_networks": resolved_networks
            })

        vpn_db.append(topo_entry)

    return {
        "source": "fmc_api",
        "domain_uuid": client.domain_uuid,
        "vpn_topologies": vpn_db
    }

def main():
    parser = argparse.ArgumentParser(description="Fetch VPN configurations from Cisco FMC REST API.")
    parser.add_argument("--host", required=True, help="FMC IP address or hostname.")
    parser.add_argument("--username", required=True, help="FMC username.")
    parser.add_argument("--password", default=None,
                         help="FMC password. INSECURE: visible in process listings (ps/history). "
                              "Omit this flag to be prompted securely via getpass instead.")
    parser.add_argument("--port", type=int, default=443, help="FMC port (default: 443).")
    parser.add_argument("--ca-bundle", default=None,
                         help="Path to a CA certificate bundle to validate the FMC's TLS certificate.")
    parser.add_argument("--insecure", action="store_true",
                         help="Disable TLS certificate verification entirely. Only use against "
                              "lab FMCs with self-signed certificates.")
    parser.add_argument("--output", default=None, help="Path to write structured JSON config data.")
    args = parser.parse_args()

    password = args.password
    if not password:
        password = getpass.getpass(f"FMC password for {args.username}@{args.host}: ")
    else:
        print("Warning: --password was supplied on the command line and may be visible to other "
              "local users via 'ps' or shell history. Prefer omitting it and using the secure prompt.",
              file=sys.stderr)

    if args.insecure:
        verify = False
    elif args.ca_bundle:
        verify = args.ca_bundle
    else:
        verify = True

    vpn_data = crawl_fmc_vpn(
        host=args.host,
        username=args.username,
        password=password,
        port=args.port,
        verify=verify
    )

    if not vpn_data:
        sys.exit(1)

    output_json = json.dumps(vpn_data, indent=4)
    if args.output:
        try:
            import os
            os.makedirs(os.path.dirname(args.output), exist_ok=True)
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(output_json)
            print(f"Successfully fetched FMC VPN config and saved to {args.output}")
        except Exception as e:
            print(f"Error writing output file: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        print(output_json)

if __name__ == "__main__":
    main()
