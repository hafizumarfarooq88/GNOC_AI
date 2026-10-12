#!/usr/bin/env python3
import argparse
import getpass
import sys
import json
from netmiko import ConnectHandler
from parse_cisco_config import CiscoConfigParser

def fetch_running_config(host, username, password, port=22, secret=None):
    device = {
        'device_type': 'cisco_asa',
        'host': host,
        'username': username,
        'password': password,
        'port': port,
        'secret': secret,
    }
    
    print(f"Connecting to {host}:{port} via SSH...")
    try:
        connection = ConnectHandler(**device)
        if secret:
            connection.enable()
        
        print("Fetching running configuration...")
        running_config = connection.send_command("show running-config")
        connection.disconnect()
        return running_config
    except Exception as e:
        print(f"Failed to connect or fetch configuration: {e}", file=sys.stderr)
        return None

def main():
    parser = argparse.ArgumentParser(description="Fetch and parse live Cisco ASA configurations via SSH.")
    parser.add_argument("--host", required=True, help="IP address or hostname of the Cisco ASA.")
    parser.add_argument("--username", required=True, help="SSH username.")
    parser.add_argument("--password", default=None,
                         help="SSH password. INSECURE: visible in process listings (ps/history). "
                              "Omit this flag to be prompted securely via getpass instead.")
    parser.add_argument("--port", type=int, default=22, help="SSH port (default: 22).")
    parser.add_argument("--secret", default=None, help="Enable password (if required).")
    parser.add_argument("--backup-path", default="backups/live_backup.txt", help="Path to write raw backup file.")
    parser.add_argument("--output", default=None, help="Path to write structured JSON config data.")
    args = parser.parse_args()

    password = args.password
    if not password:
        password = getpass.getpass(f"SSH password for {args.username}@{args.host}: ")
    elif password:
        print("Warning: --password was supplied on the command line and may be visible to other "
              "local users via 'ps' or shell history. Prefer omitting it and using the secure prompt.",
              file=sys.stderr)

    config_text = fetch_running_config(
        host=args.host,
        username=args.username,
        password=password,
        port=args.port,
        secret=args.secret
    )
    
    if not config_text:
        sys.exit(1)
        
    # Write raw backup
    try:
        import os
        os.makedirs(os.path.dirname(args.backup_path), exist_ok=True)
        with open(args.backup_path, 'w', encoding='utf-8') as f:
            f.write(config_text)
        print(f"Raw running configuration backed up to {args.backup_path}")
    except Exception as e:
        print(f"Warning: Could not save raw backup file: {e}", file=sys.stderr)
        
    # Parse configuration
    config_parser = CiscoConfigParser(config_text)
    parsed_data = config_parser.parse()
    
    output_json = json.dumps(parsed_data, indent=4)
    if args.output:
        try:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(output_json)
            print(f"Successfully parsed and wrote structured config to {args.output}")
        except Exception as e:
            print(f"Error writing output file: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        print(output_json)

if __name__ == "__main__":
    main()
