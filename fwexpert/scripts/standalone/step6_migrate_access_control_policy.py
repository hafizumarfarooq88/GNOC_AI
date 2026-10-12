#!/usr/bin/env python3
"""
step6_migrate_access_control_policy.py -- NOT YET IMPLEMENTED. Reads this stub's docstring
before doing anything else.

WHY THIS SCRIPT DOES NOTHING YET
    The underlying migration engine has never actually translated or written ACL/Access Control
    Policy rules to FMC. In the original tool (scripts/replicate_config.py, lines 3389-3401),
    Access Control Policy handling is a documented placeholder: it acquires and releases a lock
    on the target ACP, logs "(placeholder)", and does nothing else -- no ACL is read, no rule is
    translated, no rule is ever sent. That was true before this standalone toolkit existed, and
    copying that placeholder into a new file wouldn't make it any more real. Rather than ship a
    script whose name implies it migrates ACLs while it silently does nothing, this stub says so
    directly and exits without touching your source file or the FMC at all.

WHAT WOULD BE NEEDED TO BUILD THIS FOR REAL
    Translating ASA `access-list` entries (parsed_data['acls']) into FMC AccessRule payloads is a
    materially bigger effort than steps 1-5, for reasons that don't apply to objects/groups/NAT:
      - ASA ACLs are ordered, first-match rule sets bound to an interface (access-group); FMC
        Access Control Policy rules are ordered within categories/sections and can reference
        zones, applications, URLs, users, and intrusion/file policies that have no ASA equivalent
        at all -- there is no 1:1 field mapping to lean on the way there is for a host object.
      - Rule action semantics (permit/deny + implicit deny-at-end vs. FMC's own default action)
        need explicit, reviewable translation decisions, not a best-effort guess.
      - Getting this wrong is higher-stakes than an object/group/NAT mistake: an incorrectly
        translated ACL can silently permit traffic that should have been blocked, or block traffic
        that should have been permitted -- exactly the kind of gap this toolkit's whole design
        philosophy (loud, never silent, validated in parallel with a human) exists to prevent, so
        it deserves its own careful design pass, not a rushed bolt-on to this build.

WHAT TO DO INSTEAD, FOR NOW
    - Use step1-step5 to migrate objects, groups, and NAT rules -- all fully implemented.
    - Build Access Control Policy rules manually in the FMC UI (or with Cisco's own Secure
      Firewall Migration Tool, which DOES support ACP translation) using the objects/groups this
      toolkit already created -- they're immediately usable as ACP match criteria once created.
    - Run step7_validate_migration.py to confirm everything steps 1-5 were responsible for is
      actually in place before you rely on it.

    If/when ACP migration is built for real, this stub will be replaced with a working script
    under this same name -- nothing else about the step1-step5/step7 interface needs to change.
"""
import sys


def main():
    print("=" * 70)
    print("STEP 6: Access Control Policy migration -- NOT YET IMPLEMENTED")
    print("=" * 70)
    print("""
This script intentionally does nothing. The underlying engine has never actually
translated or written ACL/Access Control Policy rules to FMC -- see this file's
docstring (open it in an editor, or run: python -m pydoc step6_migrate_access_control_policy)
for the full explanation of why, and what's recommended instead in the meantime.

No source file was read. No connection to any FMC was made. Nothing was sent.
""")
    sys.exit(3)


if __name__ == "__main__":
    main()
