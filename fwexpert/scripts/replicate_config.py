#!/usr/bin/env python3
import os
import re
import sys
import math
import json
import time
import argparse
import requests
import urllib3
import ipaddress
import logging
import getpass
from datetime import datetime
from parse_cisco_config import CiscoConfigParser

# Configure logging
logger = logging.getLogger("replicate_config")
logger.setLevel(logging.DEBUG)
_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
logger.addHandler(_handler)


def mask_psk(value):
    """Mask pre-shared keys in output, showing only first 2 and last 2 chars."""
    if not value or len(value) <= 4:
        return "****"
    return f"{value[:2]}{'*' * (len(value) - 4)}{value[-2:]}"


# FMC naming constraints: max 64 chars, only alphanumeric + underscore + hyphen
_FMC_NAME_SANITIZE_RE = re.compile(r'[^A-Za-z0-9_\-]')

# --- Company API-deployment policy (see post_objects_bulk()) --------------------------------
# Every object/object-group/NAT rule this tool actually CREATES on a live FMC (never anything it
# merely REUSES by matching an existing FMC object) is:
#   1. Named with this prefix (objects/groups only -- FMC's NAT-rule schema has no "name" field
#      at all, so NAT rules can't carry it and get the DTA_ prefix in this description instead).
#   2. Given this exact description, so anyone auditing the FMC later can immediately tell which
#      objects/groups/NAT rules were written by this tool via its API, as opposed to configured
#      by hand through the FMC UI.
#   3. Sent to the FMC in batches of at most MAX_BATCH_SIZE at a time, with an explicit human
#      go-ahead required between batches on a live (non-dry-run) push -- see
#      FMCReplicator.confirm_batches / post_objects_bulk(). This is a hard company policy limit,
#      not a tunable default: batch_size is always clamped to this value.
DTA_NAME_PREFIX = "DTA_"
DTA_DESCRIPTION = "Deployed_Through_API"
FMC_NAME_MAX_LEN = 64
MAX_BATCH_SIZE = 10


def _dedupe_name(base, reserved_names):
    """Given a base candidate name and a set of names already claimed, return a name guaranteed
    NOT to be in reserved_names, appending a numeric suffix ("_2", "_3", ...) if `base` itself is
    already taken, and respecting FMC's 64-character name limit. Adds the chosen name to
    reserved_names before returning. Returns (name, was_deduplicated).

    Shared by sanitize_fmc_name() (de-colliding a name that needed character/length sanitizing)
    and detect_same_name_value_mismatches()'s caller in sanitize_parsed_names() (force-renaming a
    name that needed NO sanitizing but whose FMC same-name object has a different definition).
    """
    candidate = base
    deduped = False
    if candidate in reserved_names:
        deduped = True
        n = 2
        while True:
            suffix = f"_{n}"
            candidate = base[:64 - len(suffix)] + suffix
            if candidate not in reserved_names:
                break
            n += 1
    reserved_names.add(candidate)
    return candidate, deduped


def sanitize_fmc_name(name, reserved_names=None):
    """Sanitize an ASA object name for FMC compatibility.

    FMC rejects names with special characters (@ . / : etc.) and names > 64 chars. Invalid
    characters are replaced with '_'; names over 64 characters are truncated to 64.

    If `reserved_names` is given (a mutable set the caller shares across every name it sanitizes
    in the same run -- both names already configured on the live FMC and names already assigned
    earlier in this same pass), and the sanitized result collides with something already in that
    set even though the ORIGINAL name was different, a numeric suffix ("_2", "_3", ...) is
    appended until the result is unique (via _dedupe_name()), and the final chosen name is added
    to `reserved_names` before returning.

    This exists because two different ASA object names that happen to sanitize to the identical
    64-char (or shorter) FMC name -- extremely common with long auto-generated names that only
    differ after character 64, or two names containing different invalid characters in the same
    position -- would otherwise silently collide: whichever is processed second overwrites the
    first in parsed_data's dict before either payload is even built, permanently losing the first
    object's definition and silently redirecting every NAT/ACL/group reference to it onto the
    second object's value instead.

    A name that needs NO sanitizing (unchanged, <=64 chars) is never de-collided HERE even if
    it's already in reserved_names -- by itself that's the normal "this exact object already
    exists on FMC, reuse it" case, handled elsewhere via uuid_map lookup. But see
    sanitize_parsed_names()'s `value_mismatch_names` parameter: an unchanged name IS force-renamed
    (via _dedupe_name() directly, bypassing this function) when the existing FMC object of that
    exact name turns out to have a DIFFERENT value/membership than the ASA source -- reusing it
    in that case would be silently wrong, not a legitimate reuse. See
    detect_same_name_value_mismatches().

    Returns (sanitized_name, was_changed, was_deduplicated). was_deduplicated is True only when a
    numeric de-collision suffix had to be appended.
    """
    base = _FMC_NAME_SANITIZE_RE.sub('_', name)
    if len(base) > 64:
        base = base[:64]

    if reserved_names is None or base == name:
        return base, base != name, False

    candidate, deduped = _dedupe_name(base, reserved_names)
    return candidate, candidate != name, deduped


def _resolve_placeholders(value, placeholder_map):
    """Recursively walk a wire payload (dict/list/scalar) and replace any string that exactly
    matches a "pending-uuid-<name>" placeholder with the real FMC UUID it now resolves to.

    A plan-mode run freezes forward references (e.g. a network group's member "id", or a NAT
    rule's originalSource/translatedNetwork "id") as f"pending-uuid-{fmc_name}" placeholders,
    because the real UUID doesn't exist yet -- the referenced object hasn't been created. At
    apply time (see FMCReplicator.apply_push_batches()), batches are replayed in the exact same
    order they were planned in, so by the time a batch referencing an earlier placeholder is
    sent, that earlier batch has (assuming it was approved and pushed, possibly in a prior,
    resumed run) already been created and its real UUID is known -- this substitutes it in place
    of the placeholder, everywhere it appears in the payload, before the batch is sent.

    Only strings present as keys in placeholder_map are touched; a real UUID (already-existing,
    reused-by-name FMC object) or a placeholder for a batch that hasn't been pushed yet (a bug,
    or a payload referencing something out of POST order) is left exactly as-is -- the latter
    will simply fail against the live FMC with a clear "invalid reference" error rather than
    silently sending a bogus "pending-uuid-..." string.
    """
    if isinstance(value, dict):
        return {k: _resolve_placeholders(v, placeholder_map) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_placeholders(v, placeholder_map) for v in value]
    if isinstance(value, str) and value in placeholder_map:
        return placeholder_map[value]
    return value


class FMCReplicator:
    def __init__(self, host, username, password, port=443, verify=True, dry_run=False,
                 rollback_on_fail=False, plan_mode=False, batch_size=MAX_BATCH_SIZE,
                 confirm_batches=False):
        """
        batch_size caps how many objects/object-groups/NAT rules post_objects_bulk() sends to the
        FMC in a single bulk-create API call -- always clamped to MAX_BATCH_SIZE (10) regardless
        of what's passed in; this is a hard company policy limit, not a tunable default.

        confirm_batches, when True (only meaningful on a real live push -- dry_run=False), makes
        post_objects_bulk() pause and require an explicit human go-ahead after every batch before
        sending the next one. Defaults to False here so direct/library/test use of FMCReplicator
        is never unexpectedly blocked on stdin; the CLI entry points that perform an actual live
        push (migrate_apply.py, migrate_wizard.py's live push, replicate_config.py --push without
        --dry-run) explicitly pass confirm_batches=True.

        verify controls TLS certificate validation:
          - True (default): validate against the system CA store.
          - a string path: validate against a specific CA bundle (--ca-bundle).
          - False: disable validation entirely (--insecure). Only for lab/self-signed FMCs.

        plan_mode (used together with dry_run=True -- see migrate_plan.py) performs REAL
        read-only calls against the live FMC (authenticate, pre-fetch existing objects/zones,
        look up existing NAT rule references) so that name sanitization/collision detection runs
        against the FMC's ACTUAL current state, while every WRITE (object/rule creation, policy
        lock, deploy) remains fully simulated exactly like a normal dry run. This is what lets a
        "plan" step compute the true proposed set of renames/creates -- including the same-name/
        different-value detection, which otherwise requires a live FMC to mean anything at all --
        without writing a single thing to the FMC. Plain dry_run=True (plan_mode=False, the
        default) skips ALL network calls, including reads, and remains the fast/offline path used
        by tests and --dry-run.
        """
        self.host = host
        self.username = username
        self.password = password
        self.plan_mode = plan_mode
        self.port = port
        self.verify = verify
        self.base_url = f"https://{host}:{port}"
        self.dry_run = dry_run
        self.rollback_on_fail = rollback_on_fail
        self.batch_size = max(1, min(int(batch_size or MAX_BATCH_SIZE), MAX_BATCH_SIZE))
        self.confirm_batches = confirm_batches
        # Every DTA_-prefixed name assigned so far in this run, so two different newly-created
        # objects can never collide after tagging -- see _assign_dta_name().
        self.dta_assigned_names = set()
        # original_name -> fmc_name for every object/group actually CREATED (not reused) so far
        # in this run. Used by the migration/plan report to show, per NAT rule, whether each
        # object it references is newly-created (DTA_-tagged) or an existing FMC object being
        # reused as-is.
        self.newly_created_names = {}
        # Set True the moment an operator declines to continue past a batch (see
        # _confirm_next_batch()). Every subsequent post_objects_bulk() call in this run --
        # including later categories and later NAT policies -- then marks its items
        # NOT_ATTEMPTED and makes no further API calls, for the rest of this run.
        self.apply_aborted = False
        # Populated only when plan_mode is True: one entry per batch post_objects_bulk() would
        # send, in POST order, with the exact wire payloads (already DTA_-tagged) and a
        # human-readable preview -- this is the frozen, ready-to-push configuration that
        # migrate_plan.py persists into the plan JSON and migrate_apply.py's apply_push_batches()
        # replays batch-by-batch (showing this exact preview and asking for approval BEFORE each
        # send, not after -- see post_objects_bulk() below). Left empty for plain dry-run/live
        # runs -- only a plan run needs to freeze this.
        self.planned_batches = []

        if self.verify is False:
            # Only suppress the InsecureRequestWarning when THIS instance actually opted into
            # --insecure mode, rather than unconditionally at module import time (which used to
            # silently disable the warning for every other module/thread in the same process).
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            logger.warning("TLS certificate verification is DISABLED (--insecure). "
                            "Traffic to the FMC could be intercepted. Use --ca-bundle for production.")

        self.token = None
        self.refresh_token = None
        self.token_time = None
        self.domain_uuid = None
        self.headers = {}
        
        # Maps name -> UUID for all FMC objects
        self.uuid_map = {}
        # Maps zone name -> Zone UUID
        self.zone_map = {}
        # Maps value_key -> (name, uuid) for value-based deduplication
        self.value_map = {}
        # Maps group_member_signature -> (name, uuid)
        self.group_value_map = {}
        # Maps an EXISTING FMC object/group name -> a comparable signature of its current
        # definition (value for Host/Network/Range/FQDN/port objects, sorted member signature for
        # NetworkGroup/PortObjectGroup). Used to detect the case where an ASA object/group has the
        # exact same name as something already on the FMC, but a DIFFERENT definition -- see
        # detect_same_name_value_mismatches().
        self.existing_object_signatures = {}
        
        self.fmc_version = "Unknown"
        
        # Track created objects for rollback (stack of tuples: (path, name))
        self.created_objects = []
        
        # Migration tracking logs
        self.log_summary = {
            "Network Objects": [],
            "Service Objects": [],
            "Network Groups": [],
            "Service Groups": [],
            "NAT Rules": [],
            "Object NAT Rules": []
        }

    def authenticate(self):
        if self.dry_run and not self.plan_mode:
            logger.info("[DRY-RUN] Simulating authentication to FMC...")
            self.domain_uuid = "mock-domain-uuid-1234"
            self.fmc_version = "7.2.4 (Simulated)"
            return True

        url = f"{self.base_url}/api/fmc_platform/v1/auth/generatetoken"
        logger.info(f"Authenticating to FMC at {self.base_url}...")
        try:
            response = requests.post(
                url,
                auth=(self.username, self.password),
                verify=self.verify,
                timeout=15
            )
            response.raise_for_status()
            self.token = response.headers.get("X-auth-access-token")
            self.domain_uuid = response.headers.get("DOMAIN_UUID")
            if not self.domain_uuid and response.json().get("domains"):
                self.domain_uuid = response.json()["domains"][0]["uuid"]
            
            if not self.token or not self.domain_uuid:
                logger.error("Failed to extract token or Domain UUID.")
                return False
                
            self.headers = {
                "X-auth-access-token": self.token,
                "Content-Type": "application/json"
            }
            self.refresh_token = response.headers.get("X-auth-refresh-token")
            self.token_time = time.time()
            # Security: clear credentials from memory now that we have a token
            self.password = None
            self.username = None
            logger.info(f"Authenticated successfully. Domain UUID: {self.domain_uuid}")
            return True
        except Exception as e:
            logger.error(f"FMC authentication failed: {e}")
            return False

    def _refresh_token_if_needed(self):
        """Refresh FMC auth token before it expires (30 min lifetime, refresh at 25 min)."""
        if (self.dry_run and not self.plan_mode) or not self.token_time:
            return
        elapsed = time.time() - self.token_time
        if elapsed < 1500:  # 25 minutes
            return
        logger.info("Refreshing FMC auth token (approaching 30-min expiry)...")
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
            self.headers["X-auth-access-token"] = self.token
            logger.info("Token refreshed successfully.")
        except Exception as e:
            logger.warning(f"Token refresh failed: {e}. Re-authenticating...")
            self.authenticate()

    def _request_with_retry(self, method, url, max_retries=5, **kwargs):
        """Execute an HTTP request with exponential backoff on 429/503."""
        self._refresh_token_if_needed()
        for attempt in range(max_retries):
            try:
                response = method(url, headers=self.headers, verify=self.verify, **kwargs)
                if response.status_code in (429, 503):
                    retry_after = response.headers.get("Retry-After")
                    if retry_after:
                        wait = int(retry_after)
                    else:
                        wait = min(2 ** attempt * 2, 60)  # 2, 4, 8, 16, 32 sec
                    logger.warning(f"Rate-limited ({response.status_code}). Retrying in {wait}s (attempt {attempt+1}/{max_retries})...")
                    time.sleep(wait)
                    continue
                return response
            except requests.exceptions.ConnectionError as e:
                wait = min(2 ** attempt * 2, 60)
                logger.warning(f"Connection error: {e}. Retrying in {wait}s (attempt {attempt+1}/{max_retries})...")
                time.sleep(wait)
        # Final attempt without catching
        return method(url, headers=self.headers, verify=self.verify, **kwargs)

    def get_fmc_version(self):
        if self.dry_run and not self.plan_mode:
            return self.fmc_version

        url = f"{self.base_url}/api/fmc_platform/v1/info/serverinfo"
        logger.info("Checking target FMC version and system details...")
        try:
            response = requests.get(url, headers=self.headers, verify=self.verify, timeout=15)
            response.raise_for_status()
            server_info = response.json()
            version = None
            if isinstance(server_info, list) and len(server_info) > 0:
                version = server_info[0].get("serverVersion")
            elif isinstance(server_info, dict):
                version = server_info.get("serverVersion")
                
            if version:
                logger.info(f"Target FMC version detected: {version}")
                match = re.match(r'^(\d+)\.(\d+)', version)
                if match:
                    major = int(match.group(1))
                    minor = int(match.group(2))
                    if major < 6 or (major == 6 and minor < 6):
                        logger.warning(f"FMC version {version} is older than v6.6. Some API features may not be supported.")
                return version
            else:
                logger.warning("Could not extract FMC version from serverinfo response.")
                return "Unknown"
        except Exception as e:
            logger.warning(f"Failed to retrieve FMC version info: {e}")
            return "Unknown"

    def get_all_items(self, path):
        if self.dry_run and not self.plan_mode:
            return []

        items = []
        url = f"{self.base_url}{path}"
        separator = "&" if "?" in path else "?"
        url += f"{separator}limit=1000"

        while url:
            try:
                response = self._request_with_retry(requests.get, url, timeout=15)
                if response.status_code == 200:
                    data = response.json()
                    items.extend(data.get("items", []))
                    next_link = data.get("links", {}).get("next")
                    if next_link:
                        if next_link.startswith("http"):
                            url = next_link
                        else:
                            url = f"{self.base_url}{next_link}"
                    else:
                        url = None
                else:
                    logger.warning(f"GET {url} returned {response.status_code}")
                    url = None
            except Exception as e:
                logger.error(f"Error fetching items from {url}: {e}")
                url = None
        return items

    def get_single_item(self, path):
        """GET a single (non-paginated) JSON object from the FMC API -- e.g. a specific
        assignment/policyassignments/{policyUUID} resource, which returns one object rather than
        an {"items": [...]} page. Returns None on any failure or in dry-run mode (no network
        calls), so callers should treat a None result as "couldn't verify" rather than "empty".
        """
        if self.dry_run and not self.plan_mode:
            return None
        url = f"{self.base_url}{path}"
        try:
            response = self._request_with_retry(requests.get, url, timeout=15)
            if response.status_code == 200:
                return response.json()
            logger.warning(f"GET {url} returned {response.status_code}")
        except Exception as e:
            logger.warning(f"Error fetching {url}: {e}")
        return None

    def deploy(self):
        """Trigger an FMC deployment of staged changes to every device with pending changes.

        Uses the FMC deployment API:
          GET  /api/fmc_config/v1/domain/{domainUUID}/deployment/deployabledevices
          POST /api/fmc_config/v1/domain/{domainUUID}/deployment/deploymentrequests

        NOTE: this method was called from main() (the --deploy flag) but was never actually
        defined anywhere on this class — every live run of `--deploy` would raise
        AttributeError: 'FMCReplicator' object has no attribute 'deploy' immediately after the
        push otherwise succeeded. Found while building an automated test around the migration
        wizard's "deploy now?" step.

        Returns True on a successful (or simulated, or no-op-because-nothing-pending) deployment
        request, False if it could not be fetched/submitted.
        """
        if self.dry_run:
            logger.info("[DRY-RUN] Simulating FMC deployment (no devices actually deployed).")
            return True

        domain = self.domain_uuid
        url = f"{self.base_url}/api/fmc_config/v1/domain/{domain}/deployment/deployabledevices"
        try:
            response = self._request_with_retry(requests.get, url, timeout=30)
            if response.status_code != 200:
                logger.error(f"Could not fetch deployable devices: {response.status_code} - {response.text}")
                return False
            items = response.json().get("items", [])
        except Exception as e:
            logger.error(f"Error fetching deployable devices: {e}")
            return False

        if not items:
            logger.info("No devices have pending changes to deploy.")
            return True

        device_list = []
        version = None
        for item in items:
            device_uuid = (item.get("device") or {}).get("id") or item.get("id")
            if device_uuid:
                device_list.append(device_uuid)
            if not version:
                version = item.get("version")

        logger.info(f"Deploying pending changes to {len(device_list)} device(s)...")
        deploy_url = f"{self.base_url}/api/fmc_config/v1/domain/{domain}/deployment/deploymentrequests"
        payload = {
            "type": "DeploymentRequest",
            "forceDeploy": True,
            "ignoreWarning": True,
            "version": version,
            "deviceList": device_list
        }
        try:
            response = self._request_with_retry(requests.post, deploy_url, json=payload, timeout=30)
            if response.status_code in (200, 201, 202):
                logger.info("Deployment request accepted by FMC.")
                return True
            logger.error(f"Deployment request failed: {response.status_code} - {response.text}")
            return False
        except Exception as e:
            logger.error(f"Error triggering deployment: {e}")
            return False

    def pre_fetch_existing_objects(self):
        if self.dry_run and not self.plan_mode:
            # No live FMC to query in plain dry-run mode, so there is nothing to pre-fetch.
            # value_map/uuid_map/group_value_map are intentionally left empty here rather than
            # pre-populated with fabricated "existing object" entries: hardcoding a specific
            # customer's object names/UUIDs (as this used to do) would silently trigger fake
            # value-based deduplication for any other customer's config that happens to
            # reference the same literal IP addresses, renaming their objects to match an
            # unrelated environment. Callers that want to exercise the dedup path in a dry run
            # should populate replicator.value_map/group_value_map explicitly with the specific
            # scenario they're testing (see tests/test_replication.py for an example).
            #
            # plan_mode is the deliberate exception: it performs this exact fetch for REAL (a
            # read-only call) so a "plan" step can compute true renames/collisions against the
            # FMC's actual current state, while every WRITE later in push_to_fmc() still stays
            # fully simulated because dry_run is still True. See FMCReplicator.__init__.
            logger.info("[DRY-RUN] Skipping pre-fetch of existing FMC objects (no live FMC in dry-run mode).")
            return
        if self.plan_mode:
            logger.info("[PLAN MODE] Pre-fetching existing objects/zones from the live FMC "
                        "(read-only -- nothing will be written).")

        domain = self.domain_uuid
        endpoints = {
            "Host": f"/api/fmc_config/v1/domain/{domain}/object/hosts?expanded=true",
            "Network": f"/api/fmc_config/v1/domain/{domain}/object/networks?expanded=true",
            "Range": f"/api/fmc_config/v1/domain/{domain}/object/ranges?expanded=true",
            "FQDN": f"/api/fmc_config/v1/domain/{domain}/object/fqdns?expanded=true",
            "TCPPortObject": f"/api/fmc_config/v1/domain/{domain}/object/tcpportobjects?expanded=true",
            "UDPPortObject": f"/api/fmc_config/v1/domain/{domain}/object/udpportobjects?expanded=true",
            "ICMPV4Object": f"/api/fmc_config/v1/domain/{domain}/object/icmpv4objects?expanded=true",
            "ICMPV6Object": f"/api/fmc_config/v1/domain/{domain}/object/icmpv6objects?expanded=true",
            "ProtocolPortObject": f"/api/fmc_config/v1/domain/{domain}/object/protocolportobjects?expanded=true",
            "NetworkGroup": f"/api/fmc_config/v1/domain/{domain}/object/networkgroups?expanded=true",
            "PortObjectGroup": f"/api/fmc_config/v1/domain/{domain}/object/portobjectgroups?expanded=true",
            "SecurityZone": f"/api/fmc_config/v1/domain/{domain}/object/securityzones"
        }
        
        logger.info("Pre-fetching existing objects and zones from FMC to optimize migration...")
        for obj_type, path in endpoints.items():
            items = self.get_all_items(path)
            for item in items:
                name = item.get("name")
                uuid = item.get("id") or item.get("uuid")
                if name and uuid:
                    if obj_type == "SecurityZone":
                        self.zone_map[name] = uuid
                    else:
                        self.uuid_map[name] = uuid
                        
                    # Map values for deduplication, and record a comparable signature of this
                    # object's CURRENT definition keyed by name (existing_object_signatures) --
                    # used to detect an ASA object/group that has the exact same name as this one
                    # but a different value/membership, which must never be silently reused.
                    if obj_type in ["Host", "Network", "Range", "FQDN"]:
                        val = item.get("value")
                        if val:
                            self.value_map[f"{obj_type}:{val}"] = (name, uuid)
                            self.existing_object_signatures[name] = f"{obj_type}:{val}"
                    elif obj_type in ["TCPPortObject", "UDPPortObject"]:
                        port = item.get("port")
                        if port:
                            self.value_map[f"{obj_type}:{port}"] = (name, uuid)
                            self.existing_object_signatures[name] = f"{obj_type}:{port}"
                    elif obj_type in ["ICMPV4Object", "ICMPV6Object"]:
                        key = f"{obj_type}:{item.get('icmpType')}:{item.get('code')}"
                        self.value_map[key] = (name, uuid)
                        self.existing_object_signatures[name] = key
                    elif obj_type == "ProtocolPortObject":
                        key = f"ProtocolPortObject:{item.get('protocol')}"
                        self.value_map[key] = (name, uuid)
                        self.existing_object_signatures[name] = key
                    elif obj_type in ("NetworkGroup", "PortObjectGroup"):
                        # Create signature for group members. Both group types' member arrays use
                        # the same "objects: [{name, type, id}]" / "literals: [{type, value}]"
                        # shape, so one branch covers both -- previously only NetworkGroup built
                        # this signature at all, meaning a same-named service group with different
                        # members was never checked.
                        sig = []
                        for obj in item.get("objects", []):
                            sig.append(f"object:{obj.get('name')}")
                        for lit in item.get("literals", []):
                            sig.append(f"literal:{lit.get('type')}:{lit.get('value')}")
                        sig.sort()
                        sig_str = ",".join(sig)
                        self.existing_object_signatures[name] = sig_str
                        if obj_type == "NetworkGroup" and sig:
                            self.group_value_map[sig_str] = (name, uuid)

        logger.info(f"Cached {len(self.uuid_map)} objects/groups and {len(self.zone_map)} zones from FMC.")

    @staticmethod
    def _display_name_for_payload(payload, category, index):
        """Named objects (hosts/networks/groups/ports) carry a "name" field the API echoes
        back. Rule-type payloads (e.g. FTDManualNatRule) do not — FMC's schema has no "name"
        property for NAT rules — so without a fallback, every NAT rule collapses into a single
        indistinguishable "None" entry in both the dry-run log and uuid_map (a real key
        collision: uuid_map[None] gets overwritten by each subsequent rule). Build a readable,
        unique label from the rule's own content instead.
        """
        name = payload.get("name")
        if name:
            return name
        src = (payload.get("originalSource") or payload.get("originalNetwork") or {}).get("id") \
            or payload.get("sourceNetworks")
        dst = (payload.get("originalDestination") or payload.get("translatedNetwork") or {}).get("id") \
            or payload.get("destinationNetworks")
        if src or dst:
            return f"{category} #{index+1} ({src or '?'} -> {dst or '?'})"
        return f"{category} #{index+1}"

    def _summarize_wire_item(self, category, orig_name, wire_payload):
        """Build a short, human-readable one-line preview of a single wire payload -- the exact
        body that would be sent to the FMC -- for the pre-push approval screen
        (apply_push_batches() in migrate_apply.py / migrate_wizard.py) and for the plan report.
        Written from the operator's point of view (original ASA name -> FMC name actually sent),
        unlike _display_name_for_payload() above which exists for internal dry-run logging.
        """
        wire_name = wire_payload.get("name")
        obj_type = wire_payload.get("type") or category
        if wire_name:
            if orig_name and orig_name != wire_name:
                return f"[{obj_type}] {orig_name}  ->  {wire_name}"
            return f"[{obj_type}] {wire_name}"
        # NAT rule payloads have no "name" field at all -- describe by source/destination
        # reference instead, same fallback fields _display_name_for_payload() uses.
        src = (wire_payload.get("originalSource") or wire_payload.get("originalNetwork") or {}).get("id") \
            or wire_payload.get("sourceNetworks")
        dst = (wire_payload.get("originalDestination") or wire_payload.get("translatedNetwork") or {}).get("id") \
            or wire_payload.get("destinationNetworks")
        if src or dst:
            return f"[{obj_type}] {category} rule ({src or '?'} -> {dst or '?'})"
        return f"[{obj_type}] {category} rule"

    def _assign_dta_name(self, original_name):
        """Compute the DTA_-prefixed name actually sent to the FMC for a newly-created
        object/group. Never applied to objects/groups this run only REUSES (matched by exact
        name against the live FMC) -- those are filtered out in push_to_fmc() before ever
        reaching post_objects_bulk(), so they're never touched here.

        Truncated so the result never exceeds FMC's FMC_NAME_MAX_LEN (64) characters, and
        de-collided (via the same numeric-suffix mechanism sanitize_fmc_name() uses) against both
        every name already claimed on the live FMC (self.uuid_map) and every DTA_ name already
        assigned earlier in this same run -- so two different new objects can never end up with
        the same wire name just because they agree on their first 60 characters.
        """
        budget = FMC_NAME_MAX_LEN - len(DTA_NAME_PREFIX)
        base = f"{DTA_NAME_PREFIX}{original_name[:budget]}"
        reserved = set(self.uuid_map.keys()) | self.dta_assigned_names
        name, _ = _dedupe_name(base, reserved)
        self.dta_assigned_names.add(name)
        return name

    def _confirm_next_batch(self, category, batch_num, total_batches):
        """Pause after a live batch has been pushed and require an explicit human go-ahead
        before sending the next one -- company policy: never push more than
        MAX_BATCH_SIZE objects/groups/NAT rules without a manual review step in between.
        Returns True to proceed with the next batch, False to stop here for the rest of this
        apply run (see post_objects_bulk()/self.apply_aborted).
        """
        print(f"\n---- '{category}': batch {batch_num}/{total_batches} pushed. "
              f"See the [CREATED]/[FAILED] lines just printed above for exactly what happened. ----")
        try:
            val = input(f"Press Enter to push batch {batch_num + 1}/{total_batches}, "
                        f"or type 'stop' to halt this apply run here: ").strip().lower()
        except EOFError:
            val = "stop"
        return val not in ("stop", "n", "no")

    def post_objects_bulk(self, path, payloads, category, lock_policy_uuid=None, lock_policy_type=None):
        """lock_policy_uuid/lock_policy_type identify the FMC policy (e.g. the target NAT policy)
        that must be locked around an actual live push of this batch -- NAT-rule call sites pass
        these through so a plan-mode run can record them per batch (see self.planned_batches
        below) and apply_push_batches() can lock/unlock scoped to each individual batch rather
        than for the whole run. Ignored for object/group categories (no policy to lock).
        """
        if not payloads:
            return

        if self.apply_aborted:
            for x in payloads:
                self.log_summary[category].append({
                    "status": "NOT_ATTEMPTED",
                    "name": x.get("name"),
                    "type": x.get("type"),
                    "uuid": None,
                    "detail": "Not sent: the operator stopped this apply run at an earlier batch."
                })
            logger.warning(f"  [{category}] {len(payloads)} item(s) NOT sent -- this apply run "
                            f"was stopped by the operator at an earlier batch.")
            return

        # Company policy: never more than MAX_BATCH_SIZE (10) objects/groups/NAT rules in one
        # bulk-create call. Applied identically in dry-run/plan mode too, so a PLAN report shows
        # the exact same batch breakdown the live apply will actually use.
        batch_size = self.batch_size
        total_batches = math.ceil(len(payloads) / batch_size)

        for batch_num, start in enumerate(range(0, len(payloads), batch_size), start=1):
            batch = payloads[start:start + batch_size]

            # Tag every payload in this batch: DTA_-prefix the name (objects/groups only -- NAT
            # rule payloads never have a "name" field to begin with) and set the description to
            # DTA_DESCRIPTION. This is the single choke point every create -- object, group, or
            # NAT rule -- passes through, and everything reaching this function is, by
            # construction of push_to_fmc()'s create-vs-reuse split, something about to be
            # CREATED, never something merely reused. Internal bookkeeping (uuid_map, rollback,
            # group/NAT reference resolution elsewhere in push_to_fmc) always keys off the
            # ORIGINAL name captured here as orig_name -- only the literal wire body sent to the
            # FMC, and the human-facing "fmc_name" report field, use the tagged name.
            wire_batch = []
            orig_names = []
            for x in batch:
                orig_name = x.get("name")
                wire = dict(x)
                if orig_name:
                    wire["name"] = self._assign_dta_name(orig_name)
                wire["description"] = DTA_DESCRIPTION
                wire_batch.append(wire)
                orig_names.append(orig_name)

            if self.dry_run:
                # status stays "CREATED" regardless of plan_mode (reconcile_migration.py, the
                # migration report, and existing tests all key off this exact status string) --
                # only the cosmetic uuid placeholder and log tag change, so a plan-mode report
                # reads as "this WOULD be created" rather than implying a dry-run fabrication.
                tag = "[PLAN]" if self.plan_mode else "[DRY-RUN]"
                uuid_prefix = "pending-uuid" if self.plan_mode else "mock-uuid"
                detail = "Will be created on apply (plan mode -- not yet written to FMC)" if self.plan_mode \
                    else "Successfully simulated creation in bulk"
                for idx, (orig_name, wire) in enumerate(zip(orig_names, wire_batch)):
                    display_name = self._display_name_for_payload(wire, category, start + idx)
                    uuid = f"{uuid_prefix}-{display_name}"
                    key = orig_name or display_name
                    self.uuid_map[key] = uuid
                    if orig_name:
                        self.newly_created_names[orig_name] = wire.get("name")
                    logger.info(f"{tag} [CREATED] {display_name} (UUID: {uuid})")
                    self.log_summary[category].append({
                        "status": "CREATED",
                        "name": key,
                        "fmc_name": wire.get("name"),
                        "type": wire.get("type"),
                        "uuid": uuid,
                        "detail": detail
                    })
                if total_batches > 1:
                    logger.info(f"  [{category}] (plan) batch {batch_num}/{total_batches} computed "
                                f"({len(batch)} item(s)) -- the live apply will push this many per "
                                f"batch and pause for approval between batches.")

                if self.plan_mode:
                    # Freeze this batch exactly as computed -- apply_push_batches() replays these
                    # in order at apply time instead of recomputing the plan, so what the operator
                    # approved in Step 2 is byte-for-byte what gets sent in Step 3.
                    self.planned_batches.append({
                        "batch_index": len(self.planned_batches),
                        "category": category,
                        "path": path,
                        "wire_batch": wire_batch,
                        "orig_names": orig_names,
                        "preview": [self._summarize_wire_item(category, o, w)
                                    for o, w in zip(orig_names, wire_batch)],
                        "lock_policy_uuid": lock_policy_uuid,
                        "lock_policy_type": lock_policy_type,
                    })
                continue

            url = f"{self.base_url}{path}"
            separator = "&" if "?" in path else "?"
            url += f"{separator}bulk=true"

            logger.info(f"  [{category}] Pushing batch {batch_num}/{total_batches} "
                        f"({len(wire_batch)} item(s), max {batch_size} per batch)...")
            try:
                response = self._request_with_retry(requests.post, url, json=wire_batch, timeout=30)
                if response.status_code in [200, 201, 202]:
                    res_data = response.json()
                    created_items = []
                    if isinstance(res_data, list):
                        created_items = res_data
                    elif isinstance(res_data, dict):
                        created_items = res_data.get("items", [])

                    for idx, item in enumerate(created_items):
                        uuid = item.get("id") or item.get("uuid")
                        obj_type = item.get("type")
                        if not uuid:
                            continue
                        orig_name = orig_names[idx] if idx < len(orig_names) else None
                        # The FMC response's own "name" field (when present) is now the
                        # DTA_-tagged wire name we sent, not a fresh value -- use it (or, for
                        # rule-type payloads with no name at all, the same synthesized-label
                        # fallback as before) purely for display/rollback; uuid_map is always
                        # keyed by orig_name so group/NAT reference resolution elsewhere in
                        # push_to_fmc keeps working against the ORIGINAL ASA-derived name.
                        fmc_name = item.get("name")
                        if not fmc_name and idx < len(wire_batch):
                            fmc_name = self._display_name_for_payload(wire_batch[idx], category, start + idx)
                        key = orig_name or fmc_name or uuid
                        self.uuid_map[key] = uuid
                        if orig_name:
                            self.newly_created_names[orig_name] = fmc_name
                        self.created_objects.append((f"{path}/{uuid}", fmc_name or key))
                        logger.info(f"  [{category}] [CREATED] {fmc_name or key} (UUID: {uuid})")
                        self.log_summary[category].append({
                            "status": "CREATED",
                            "name": key,
                            "fmc_name": fmc_name,
                            "type": obj_type,
                            "uuid": uuid,
                            "detail": "Successfully created in bulk"
                        })
                else:
                    err_msg = f"{response.status_code} - {response.text}"
                    logger.error(f"Bulk creation failed: {err_msg}")
                    for orig_name, wire in zip(orig_names, wire_batch):
                        self.log_summary[category].append({
                            "status": "FAILED",
                            "name": orig_name or wire.get("name"),
                            "fmc_name": wire.get("name"),
                            "type": wire.get("type"),
                            "uuid": None,
                            "detail": f"Bulk creation failed: {err_msg}"
                        })
                    if self.rollback_on_fail:
                        self.rollback()
                        sys.exit(1)
            except Exception as e:
                err_msg = str(e)
                logger.error(f"Error in bulk post: {err_msg}")
                for orig_name, wire in zip(orig_names, wire_batch):
                    self.log_summary[category].append({
                        "status": "FAILED",
                        "name": orig_name or wire.get("name"),
                        "fmc_name": wire.get("name"),
                        "type": wire.get("type"),
                        "uuid": None,
                        "detail": f"Exception: {err_msg}"
                    })
                if self.rollback_on_fail:
                    self.rollback()
                    sys.exit(1)

            # Company policy: require an explicit human go-ahead before sending the next batch.
            # Never bypassed by --yes (that flag only ever covered the single top-level "push
            # approved changes now?" confirmation in migrate_apply.py/migrate_wizard.py) --
            # per-batch approval is mandatory whenever confirm_batches is set.
            if self.confirm_batches and batch_num < total_batches:
                if not self._confirm_next_batch(category, batch_num, total_batches):
                    remaining = payloads[start + batch_size:]
                    for x in remaining:
                        self.log_summary[category].append({
                            "status": "NOT_ATTEMPTED",
                            "name": x.get("name"),
                            "type": x.get("type"),
                            "uuid": None,
                            "detail": "Not sent: the operator stopped this apply run at this batch."
                        })
                    self.apply_aborted = True
                    logger.warning(f"  [{category}] Stopped by operator after batch "
                                    f"{batch_num}/{total_batches}. {len(remaining)} remaining "
                                    f"item(s) in this category, and everything in any later "
                                    f"category, will NOT be sent for the rest of this apply run.")
                    return

    @staticmethod
    def _batch_json_filename(batch):
        """Filename for the full-JSON-payload preview file for one push batch -- stable and
        predictable (derived from batch_index + category) so a resumed run's already-written
        preview files aren't confusingly renamed, and so an operator can find "the file for batch
        3" without hunting through a timestamped list.
        """
        idx = batch.get("batch_index", 0)
        slug = re.sub(r'[^A-Za-z0-9]+', '_', str(batch.get("category") or "batch")).strip('_').lower()
        return f"apply_batch_{idx + 1:03d}_{slug or 'batch'}.json"

    def _confirm_batch_before_push(self, batch, resolved_wire_batch, batch_json_dir="output"):
        """Show the operator EXACTLY what this batch is about to send to the live FMC, and
        require an explicit go-ahead BEFORE it is sent -- never after. This is the corrected
        replacement for the old post-push _confirm_next_batch() flow when replaying a frozen
        plan: the operator must approve the configuration itself, not just whether to continue to
        the next batch after it's already live.

        Shows a readable one-line-per-item summary on-screen (from the plan's precomputed
        "preview" list) AND writes the exact, full JSON request body to a file for closer
        review -- both, not just one, per the operator's own choice of preview format.

        Returns True to push this batch now, False to stop this entire apply run here (nothing
        in this batch, or any batch after it, gets sent).
        """
        idx = batch.get("batch_index", 0)
        category = batch.get("category")
        os.makedirs(batch_json_dir, exist_ok=True)
        json_path = os.path.join(batch_json_dir, self._batch_json_filename(batch))
        try:
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump({
                    "batch_index": idx,
                    "category": category,
                    "endpoint": batch.get("path"),
                    "payload": resolved_wire_batch,
                }, f, indent=2)
        except OSError as e:
            logger.warning(f"Could not write batch preview JSON to {json_path}: {e}")
            json_path = None

        print(f"\n---- Ready to push batch {idx + 1}: '{category}' "
              f"({len(resolved_wire_batch)} item(s)) -- NOT SENT YET ----")
        for line in batch.get("preview") or []:
            print(f"    {line}")
        if json_path:
            print(f"Full JSON payload for this batch (exactly what will be POSTed): {json_path}")
        try:
            val = input("Type 'yes' to push this batch to the LIVE FMC now, or anything else to "
                        "STOP this entire apply run here (nothing in this batch or any later "
                        "batch will be sent): ").strip().lower()
        except EOFError:
            val = "stop"
        return val in ("y", "yes")

    def _post_single_batch(self, path, wire_batch):
        """POST one already-built, already-batched, already-DTA_-tagged wire payload list to the
        FMC (or simulate it in dry-run mode) -- the low-level send used by apply_push_batches().
        Unlike post_objects_bulk(), this never re-batches or re-tags: the batch was already fully
        computed and frozen at plan time, and by the time this runs the operator has already
        approved this exact payload via _confirm_batch_before_push().

        Returns (ok, created_items, error_message).
        """
        if self.dry_run:
            created = []
            for idx, item in enumerate(wire_batch):
                display_name = self._display_name_for_payload(item, "", idx)
                created.append({**item, "id": f"mock-uuid-{display_name}"})
            return True, created, None

        url = f"{self.base_url}{path}"
        separator = "&" if "?" in path else "?"
        url += f"{separator}bulk=true"
        try:
            response = self._request_with_retry(requests.post, url, json=wire_batch, timeout=30)
            if response.status_code in (200, 201, 202):
                res_data = response.json()
                if isinstance(res_data, list):
                    created_items = res_data
                elif isinstance(res_data, dict):
                    created_items = res_data.get("items", [])
                else:
                    created_items = []
                return True, created_items, None
            return False, [], f"{response.status_code} - {response.text}"
        except Exception as e:
            return False, [], str(e)

    def apply_push_batches(self, push_batches, resume_state=None, persist_fn=None,
                            batch_json_dir="output"):
        """Replay a frozen, plan-time-computed list of push batches against the LIVE FMC --
        one batch at a time, showing the operator exactly what's about to be sent and requiring
        an explicit approval BEFORE it is sent (see _confirm_batch_before_push()), resuming
        cleanly from wherever a prior run of this exact plan left off, and stopping the entire
        run the moment the operator rejects a batch or the FMC itself rejects/fails one.

        This is what migrate_apply.py's live apply and migrate_wizard.py's run_live_push() both
        call now, instead of push_to_fmc() directly -- push_to_fmc() (with plan_mode=True,
        dry_run=True) is only ever used to COMPUTE the frozen plan (see push_to_fmc()'s
        "push_batches" return value / FMCReplicator.planned_batches); this method is the only
        thing that ever actually WRITES a previously-computed plan to a live FMC.

        push_batches: the exact list frozen by a plan_mode run -- each entry has batch_index,
            category, path, wire_batch, orig_names, preview, lock_policy_uuid, lock_policy_type.
            Order matters: batches are replayed in exactly this order, because a later batch's
            wire_batch may contain "pending-uuid-<name>" forward-reference placeholders for
            objects an earlier batch creates (see _resolve_placeholders()).

        resume_state: optional {"batches": {batch_index: {"status": "PUSHED", "created": [
            {"orig_name", "fmc_name", "uuid"}, ...]}, ...}} describing what a PRIOR run of this
            exact plan already sent. Batches recorded there as PUSHED are skipped entirely -- no
            FMC contact, no re-prompt -- and their recorded "created" items seed the
            placeholder-resolution map, so a later (not-yet-pushed) batch that forward-references
            something an earlier, already-applied batch created still resolves correctly without
            ever re-deriving "already exists" from FMC name-matching. This is the resume fix for
            the bug that motivated this whole design: name-matching against DTA_-tagged names
            doesn't work, so resume must be driven by this tool's own persisted record instead.

        persist_fn: optional callable(batch_result_dict) invoked immediately after EVERY batch is
            attempted (pushed, failed, rejected, or skipped-as-already-done) -- lets the caller
            write the resumable state file to disk after each individual batch, not just at the
            end, so a mid-run crash never loses track of what was actually sent.

        Returns {"status": "COMPLETED" | "STOPPED_BY_OPERATOR" | "FAILED", "batches": [...one
        result record per batch in push_batches, in order...]}.
        """
        resume_batches = {}
        for key, val in (resume_state or {}).get("batches", {}).items():
            try:
                resume_batches[int(key)] = val
            except (TypeError, ValueError):
                continue

        placeholder_map = {}
        # Seed the placeholder map from every batch a PRIOR run already pushed, so this run can
        # resolve forward references to them without recontacting the FMC.
        for record in resume_batches.values():
            if record.get("status") != "PUSHED":
                continue
            for created in record.get("created", []):
                fmc_name = created.get("fmc_name")
                uuid = created.get("uuid")
                orig_name = created.get("orig_name")
                if fmc_name and uuid:
                    placeholder_map[f"pending-uuid-{fmc_name}"] = uuid
                if orig_name and uuid:
                    self.uuid_map[orig_name] = uuid
                    self.newly_created_names[orig_name] = fmc_name

        results = []
        run_status = "COMPLETED"

        for batch in push_batches:
            idx = batch.get("batch_index", len(results))
            category = batch.get("category")

            prior = resume_batches.get(idx)
            if prior and prior.get("status") == "PUSHED":
                logger.info(f"  [{category}] Batch {idx + 1} was already pushed in a previous "
                            f"run (resuming) -- skipping, not recontacting the FMC.")
                record = dict(prior)
                record.setdefault("batch_index", idx)
                record.setdefault("category", category)
                results.append(record)
                continue

            if self.apply_aborted:
                record = {
                    "batch_index": idx, "category": category, "status": "NOT_ATTEMPTED",
                    "orig_names": batch.get("orig_names", []),
                    "detail": "Not sent: this apply run was stopped at an earlier batch.",
                }
                results.append(record)
                if persist_fn:
                    persist_fn(record)
                continue

            resolved_wire_batch = [_resolve_placeholders(item, placeholder_map)
                                    for item in batch.get("wire_batch", [])]

            if not self._confirm_batch_before_push(batch, resolved_wire_batch, batch_json_dir):
                self.apply_aborted = True
                run_status = "STOPPED_BY_OPERATOR"
                record = {
                    "batch_index": idx, "category": category, "status": "REJECTED",
                    "orig_names": batch.get("orig_names", []),
                    "detail": "Operator declined this batch before it was sent. Nothing in this "
                              "batch, or any later batch, was sent to the FMC.",
                }
                results.append(record)
                if persist_fn:
                    persist_fn(record)
                logger.warning(f"  [{category}] Batch {idx + 1} rejected by operator BEFORE "
                                f"being sent. Stopping this entire apply run here -- every "
                                f"remaining batch below will be recorded as NOT_ATTEMPTED.")
                continue

            lock_uuid = batch.get("lock_policy_uuid")
            lock_type = batch.get("lock_policy_type") or "FTDNatPolicy"
            locked = False
            if lock_uuid:
                locked = self.lock_policy(lock_uuid, lock_type)
                if not locked and not self.dry_run:
                    logger.warning(f"Could not acquire {lock_type} lock for batch {idx + 1}. "
                                    f"Proceeding without lock -- concurrent edits may conflict.")
            try:
                ok, created_items, err = self._post_single_batch(batch.get("path"), resolved_wire_batch)
            finally:
                if locked:
                    self.unlock_policy(lock_uuid, lock_type)

            if not ok:
                self.apply_aborted = True
                run_status = "FAILED"
                record = {
                    "batch_index": idx, "category": category, "status": "FAILED",
                    "orig_names": batch.get("orig_names", []),
                    "detail": f"FMC rejected this batch: {err}",
                }
                results.append(record)
                if persist_fn:
                    persist_fn(record)
                logger.error(f"  [{category}] Batch {idx + 1} FAILED against the live FMC: {err}. "
                             f"Stopping this entire apply run here -- nothing after this point "
                             f"was sent. Fix the problem and resume this same apply run to "
                             f"retry from exactly this batch. Every remaining batch below will be "
                             f"recorded as NOT_ATTEMPTED.")
                continue

            orig_names = batch.get("orig_names", [])
            created_records = []
            for i, item in enumerate(created_items):
                uuid = item.get("id") or item.get("uuid")
                orig_name = orig_names[i] if i < len(orig_names) else None
                fmc_name = item.get("name")
                if not fmc_name and i < len(resolved_wire_batch):
                    fmc_name = resolved_wire_batch[i].get("name")
                if not uuid:
                    continue
                if fmc_name:
                    placeholder_map[f"pending-uuid-{fmc_name}"] = uuid
                if orig_name:
                    self.uuid_map[orig_name] = uuid
                    self.newly_created_names[orig_name] = fmc_name
                self.created_objects.append((f"{batch.get('path')}/{uuid}", fmc_name or orig_name or uuid))
                key = orig_name or fmc_name or uuid
                self.log_summary.setdefault(category, []).append({
                    "status": "CREATED",
                    "name": key,
                    "fmc_name": fmc_name,
                    "type": item.get("type"),
                    "uuid": uuid,
                    "detail": "Successfully created in bulk (applied from a previously-approved plan)",
                })
                logger.info(f"  [{category}] [CREATED] {fmc_name or key} (UUID: {uuid})")
                created_records.append({"orig_name": orig_name, "fmc_name": fmc_name, "uuid": uuid})

            record = {
                "batch_index": idx, "category": category, "status": "PUSHED",
                "orig_names": orig_names, "created": created_records,
            }
            results.append(record)
            if persist_fn:
                persist_fn(record)

        return {"status": run_status, "batches": results}

    def rollback(self):
        if not self.created_objects:
            logger.info("No objects to roll back.")
            return

        logger.info("\n======================================================================")
        logger.error("Initiating transactional rollback...")
        logger.info("======================================================================")
        
        while self.created_objects:
            path, name = self.created_objects.pop()
            if self.dry_run:
                logger.info(f"[DRY-RUN] [ROLLBACK] Deleted object: {name}")
                continue

            url = f"{self.base_url}{path}"
            try:
                response = requests.delete(url, headers=self.headers, verify=self.verify, timeout=10)
                if response.status_code in [200, 204]:
                    logger.info(f"[ROLLBACK] Successfully deleted: {name}")
                else:
                    logger.error(f"[ROLLBACK] Failed to delete: {name} ({response.status_code} - {response.text})")
            except Exception as e:
                logger.error(f"[ROLLBACK] Error deleting: {name} ({e})")
        logger.info("Rollback sequence completed.")

    def trigger_deployment(self):
        if self.dry_run:
            logger.info("[DRY-RUN] Simulating policy deployment commit...")
            return

        domain = self.domain_uuid
        url_devices = f"{self.base_url}/api/fmc_config/v1/domain/{domain}/deployment/deployabledevices"
        try:
            res = requests.get(url_devices, headers=self.headers, verify=self.verify, timeout=15)
            res.raise_for_status()
            devices = res.json().get("items", [])
            if not devices:
                logger.info("No pending changes to deploy.")
                return
            
            device_uuids = [d.get("id") or d.get("uuid") for d in devices]
            logger.info(f"Pending changes detected on {len(device_uuids)} devices. Committing changes...")
            
            url_deploy = f"{self.base_url}/api/fmc_config/v1/domain/{domain}/deployment/deploymentrequests"
            payload = {
                "type": "DeploymentRequest",
                "version": str(int(time.time())),
                "deviceList": device_uuids,
                "forceDeploy": True
            }
            
            deploy_res = requests.post(url_deploy, headers=self.headers, json=payload, verify=self.verify, timeout=15)
            if deploy_res.status_code not in [200, 201, 202]:
                logger.error(f"Failed to trigger deployment: {deploy_res.text}")
                return
                
            task_info = deploy_res.json()
            task_uuid = task_info.get("metadata", {}).get("task", {}).get("id") or task_info.get("metadata", {}).get("task", {}).get("uuid")
            if not task_uuid:
                logger.info("Deployment triggered but could not retrieve task UUID.")
                return
                
            logger.info(f"Deployment task triggered. Task UUID: {task_uuid}. Polling status...")
            
            url_task = f"{self.base_url}/api/fmc_platform/v1/tasks/{task_uuid}"
            while True:
                time.sleep(10)
                task_res = requests.get(url_task, headers=self.headers, verify=self.verify, timeout=15)
                if task_res.status_code == 200:
                    status_info = task_res.json()
                    status = status_info.get("status")
                    progress = status_info.get("progress", 0)
                    logger.info(f"Deployment Progress: {progress}% (Status: {status})")
                    
                    if status == "SUCCEEDED":
                        logger.info("Policy deployment completed successfully on FTD sensors!")
                        break
                    elif status in ["FAILED", "REJECTED"]:
                        logger.error(f"Deployment failed! Details: {status_info.get('message')}")
                        break
                else:
                    logger.warning(f"Could not retrieve task status ({task_res.status_code})")
        except Exception as e:
            logger.error(f"Error during deployment orchestration: {e}")

    def lock_policy(self, policy_id, policy_type="AccessPolicy"):
        """Acquire an exclusive lock on an FMC policy to prevent concurrent edits.

        Uses the FMC policylocks API:
        POST /api/fmc_config/v1/domain/{domainUUID}/policy/operational/policylocks

        Returns True if the lock was acquired (or dry-run), False otherwise.
        """
        if self.dry_run:
            logger.info(f"[DRY-RUN] Simulating policy lock on {policy_type} {policy_id}")
            return True

        domain = self.domain_uuid
        url = f"{self.base_url}/api/fmc_config/v1/domain/{domain}/policy/operational/policylocks"
        payload = {
            "policies": [
                {
                    "lock": "true",
                    "policy": {
                        "id": policy_id,
                        "type": policy_type
                    }
                }
            ]
        }

        try:
            self._refresh_token_if_needed()
            response = self._request_with_retry(requests.post, url, json=payload, timeout=15)
            if response.status_code in [200, 201]:
                res_data = response.json()
                policies = res_data.get("policies", [])
                for p in policies:
                    status = p.get("status", "")
                    locked_by = p.get("metadata", {}).get("lockedByUser", {}).get("name", "unknown")
                    if status == "LOCKED":
                        logger.info(f"Policy lock acquired on {policy_type} {policy_id} by '{locked_by}'")
                        return True
                    else:
                        logger.warning(f"Policy lock response status: {status} (locked by: {locked_by})")
                        return False
                # If policies list is empty but status was 200, treat as success
                logger.info(f"Policy lock request accepted for {policy_type} {policy_id}")
                return True
            elif response.status_code == 409:
                # 409 Conflict = already locked by another user
                logger.error(f"Policy {policy_id} is already locked by another user. "
                           f"Cannot acquire lock. Response: {response.text}")
                return False
            else:
                logger.error(f"Failed to lock policy {policy_id}: {response.status_code} - {response.text}")
                return False
        except Exception as e:
            logger.error(f"Error acquiring policy lock on {policy_id}: {e}")
            return False

    def unlock_policy(self, policy_id, policy_type="AccessPolicy"):
        """Release an exclusive lock on an FMC policy.

        Uses the FMC policylocks API with lock=false.
        Returns True if unlocked successfully (or dry-run), False otherwise.
        Always logs but never raises — safe to call in finally blocks.
        """
        if self.dry_run:
            logger.info(f"[DRY-RUN] Simulating policy unlock on {policy_type} {policy_id}")
            return True

        domain = self.domain_uuid
        url = f"{self.base_url}/api/fmc_config/v1/domain/{domain}/policy/operational/policylocks"
        payload = {
            "policies": [
                {
                    "lock": "false",
                    "policy": {
                        "id": policy_id,
                        "type": policy_type
                    }
                }
            ]
        }

        try:
            self._refresh_token_if_needed()
            response = self._request_with_retry(requests.post, url, json=payload, timeout=15)
            if response.status_code in [200, 201]:
                logger.info(f"Policy lock released on {policy_type} {policy_id}")
                return True
            else:
                logger.warning(f"Failed to unlock policy {policy_id}: {response.status_code} - {response.text}")
                return False
        except Exception as e:
            logger.warning(f"Error releasing policy lock on {policy_id}: {e}")
            return False


def map_asa_objects_to_fmc_by_value(parsed_data, replicator):
    """Maps ASA objects and groups to existing FMC items by VALUE and renames references."""
    if not replicator.value_map and not replicator.group_value_map:
        return

    logger.info("\nEvaluating FMC-Aware Value-Based Deduplication...")
    net_objs = parsed_data.get("network_objects", {})
    svc_objs = parsed_data.get("service_objects", {})
    groups = parsed_data.get("object_groups", {})
    acls = parsed_data.get("acls", {})
    twice_nat = parsed_data.get("twice_nat", {})

    rename_map = {} # asa_name -> fmc_name

    # 1. Map Network Objects
    mapped_net_objs = []
    for name, obj in list(net_objs.items()):
        obj_type = obj.get("type")
        val = obj.get("value")
        fmc_type = "Host"
        fmc_val = val
        
        if obj_type == "subnet":
            fmc_type = "Network"
            ip = obj.get("ip")
            mask = obj.get("mask")
            try:
                cidr = ipaddress.ip_network(f"{ip}/{mask}").prefixlen
                fmc_val = f"{ip}/{cidr}"
            except (ValueError, TypeError, ipaddress.AddressValueError):
                fmc_val = f"{ip}/24"
        elif obj_type == "range":
            fmc_type = "Range"
            fmc_val = f"{obj.get('start')}-{obj.get('end')}"
        elif obj_type == "fqdn":
            fmc_type = "FQDN"
            fmc_val = val

        key = f"{fmc_type}:{fmc_val}"
        if key in replicator.value_map:
            fmc_name, fmc_uuid = replicator.value_map[key]
            rename_map[name] = fmc_name
            replicator.uuid_map[name] = fmc_uuid
            logger.info(f"  [VALUE MATCH] Mapping ASA object '{name}' to existing FMC object '{fmc_name}' (Value: {fmc_val})")
            replicator.log_summary["Network Objects"].append({
                "status": "SKIPPED",
                "name": name,
                "type": obj_type,
                "uuid": fmc_uuid,
                "detail": f"Mapped to existing FMC object '{fmc_name}' by value"
            })
            del net_objs[name]

    # 2. Map Service Objects
    for name, obj in list(svc_objs.items()):
        proto = obj.get("protocol", "").upper()
        op = obj.get("port_operator")
        val = obj.get("port_value")
        if proto not in ["TCP", "UDP"]:
            continue
        fmc_type = "TCPPortObject" if proto == "TCP" else "UDPPortObject"
        port_val = val.replace(" ", "-") if op == "range" else val

        key = f"{fmc_type}:{port_val}"
        if key in replicator.value_map:
            fmc_name, fmc_uuid = replicator.value_map[key]
            rename_map[name] = fmc_name
            replicator.uuid_map[name] = fmc_uuid
            logger.info(f"  [VALUE MATCH] Mapping ASA service '{name}' to existing FMC service '{fmc_name}' (Port: {port_val})")
            replicator.log_summary["Service Objects"].append({
                "status": "SKIPPED",
                "name": name,
                "type": fmc_type,
                "uuid": fmc_uuid,
                "detail": f"Mapped to existing FMC service '{fmc_name}' by value"
            })
            del svc_objs[name]

    # Apply renames to group members before matching groups
    for group_name, members in groups.items():
        for m in members:
            if m.get("type") == "object" and m.get("value") in rename_map:
                m["value"] = rename_map[m["value"]]

    # 3. Map Network Groups
    for group_name, members in list(groups.items()):
        # Generate signature
        sig = []
        for m in members:
            m_type = m.get("type")
            m_val = m.get("value")
            if m_type == "object":
                # Use mapped name if renamed
                final_name = rename_map.get(m_val, m_val)
                sig.append(f"object:{final_name}")
            elif m_type == "host":
                sig.append(f"literal:Host:{m_val}")
            elif m_type == "subnet":
                try:
                    cidr = ipaddress.ip_network(f"{m.get('ip')}/{m.get('mask')}").prefixlen
                    val_str = f"{m.get('ip')}/{cidr}"
                except (ValueError, TypeError, ipaddress.AddressValueError):
                    val_str = f"{m.get('ip')}/24"
                sig.append(f"literal:Network:{val_str}")
        sig.sort()
        sig_str = ",".join(sig)

        if sig_str in replicator.group_value_map:
            fmc_name, fmc_uuid = replicator.group_value_map[sig_str]
            rename_map[group_name] = fmc_name
            replicator.uuid_map[group_name] = fmc_uuid
            logger.info(f"  [VALUE MATCH] Mapping ASA group '{group_name}' to existing FMC group '{fmc_name}'")
            replicator.log_summary["Network Groups"].append({
                "status": "SKIPPED",
                "name": group_name,
                "type": "NetworkGroup",
                "uuid": fmc_uuid,
                "detail": f"Mapped to existing FMC group '{fmc_name}' by members"
            })
            del groups[group_name]

    # 4. Replace all renamed references in remaining groups, NAT, and ACLs
    for group_name, members in groups.items():
        for m in members:
            if m.get("type") == "object" and m.get("value") in rename_map:
                m["value"] = rename_map[m["value"]]
            elif m.get("type") == "group" and m.get("value") in rename_map:
                m["value"] = rename_map[m["value"]]

    for nat in twice_nat:
        for old_name, new_name in rename_map.items():
            nat["raw"] = re.sub(r'\b' + re.escape(old_name) + r'\b', new_name, nat["raw"])
            if nat.get("real_src") == old_name: nat["real_src"] = new_name
            if nat.get("mapped_src") == old_name: nat["mapped_src"] = new_name
            if nat.get("mapped_dst") == old_name: nat["mapped_dst"] = new_name
            if nat.get("real_dst") == old_name: nat["real_dst"] = new_name

    for acl_name, rules in acls.items():
        for r in rules:
            for old_name, new_name in rename_map.items():
                r["raw"] = re.sub(r'\b' + re.escape(old_name) + r'\b', new_name, r["raw"])


def optimize_objects(parsed_data):
    logger.info("\nOptimizing configuration (deduplication and orphan clean-up)...")
    net_objs = parsed_data.get("network_objects", {})
    acls = parsed_data.get("acls", {})
    groups = parsed_data.get("object_groups", {})
    twice_nat = parsed_data.get("twice_nat", {})

    value_to_name = {}
    duplicates_map = {}
    deduped_objs = {}

    for name, obj in net_objs.items():
        val_key = f"{obj.get('type')}:{obj.get('value')}"
        if obj.get("type") == "subnet":
            val_key = f"subnet:{obj.get('ip')}/{obj.get('mask')}"
            
        if val_key in value_to_name:
            survivor = value_to_name[val_key]
            duplicates_map[name] = survivor
            logger.info(f"  [DEDUPLICATE] Mapping duplicate object '{name}' to '{survivor}'")
        else:
            value_to_name[val_key] = name
            deduped_objs[name] = obj

    for group_name, members in groups.items():
        for m in members:
            if m.get("type") == "object" and m.get("value") in duplicates_map:
                m["value"] = duplicates_map[m["value"]]

    for nat in twice_nat:
        for dup, surv in duplicates_map.items():
            nat["raw"] = re.sub(r'\b' + re.escape(dup) + r'\b', surv, nat["raw"])
            if nat.get("real_src") == dup: nat["real_src"] = surv
            if nat.get("mapped_src") == dup: nat["mapped_src"] = surv
            if nat.get("mapped_dst") == dup: nat["mapped_dst"] = surv
            if nat.get("real_dst") == dup: nat["real_dst"] = surv

    referenced = set()
    for acl_name, rules in acls.items():
        for r in rules:
            raw = r.get("raw", "")
            for word in re.findall(r'\b\S+\b', raw):
                referenced.add(word)
                
    for nat in twice_nat:
        referenced.add(nat.get("real_src"))
        referenced.add(nat.get("mapped_src"))
        referenced.add(nat.get("mapped_dst"))
        referenced.add(nat.get("real_dst"))

    def trace_group(g_name):
        if g_name in referenced:
            return
        referenced.add(g_name)
        for m in groups.get(g_name, []):
            if m.get("type") == "object":
                referenced.add(m.get("value"))
            elif m.get("type") == "group":
                trace_group(m.get("value"))

    initial_groups = [g for g in groups.keys() if g in referenced]
    for g in initial_groups:
        trace_group(g)

    final_objs = {}
    for name, obj in deduped_objs.items():
        if name in referenced:
            final_objs[name] = obj
        else:
            logger.info(f"  [ORPHAN] Excluding unused network object: {name}")

    final_groups = {}
    for name, members in groups.items():
        if name in referenced:
            final_groups[name] = members
        else:
            logger.info(f"  [ORPHAN] Excluding unused network group: {name}")

    parsed_data["network_objects"] = final_objs
    parsed_data["object_groups"] = final_groups
    logger.info(f"Optimization completed. Network Objects remaining: {len(final_objs)} | Groups remaining: {len(final_groups)}")


def _asa_network_object_signature(obj):
    """Build the same 'Type:value' signature string FMCReplicator.pre_fetch_existing_objects()
    builds for an existing FMC Host/Network/Range/FQDN object, from an ASA parsed_data
    network_objects[name] entry -- so the two can be compared directly for
    detect_same_name_value_mismatches(). Returns None if the object has no comparable value.
    """
    obj_type = obj.get("type")
    if obj_type == "host":
        val = obj.get("value")
        return f"Host:{val}" if val else None
    if obj_type == "subnet":
        ip, mask = obj.get("ip"), obj.get("mask")
        if not ip or not mask:
            return None
        try:
            cidr = ipaddress.ip_network(f"{ip}/{mask}", strict=False).prefixlen
            return f"Network:{ip}/{cidr}"
        except (ValueError, TypeError, ipaddress.AddressValueError):
            return f"Network:{ip}/{mask}"
    if obj_type == "range":
        start, end = obj.get("start"), obj.get("end")
        return f"Range:{start}-{end}" if start and end else None
    if obj_type == "fqdn":
        val = obj.get("value")
        return f"FQDN:{val}" if val else None
    return None


def _asa_service_object_signature(obj):
    """Same idea as _asa_network_object_signature() but for parsed_data service_objects[name],
    matching the "TCPPortObject:port" / "ICMPV4Object:type:code" / "ProtocolPortObject:protocol"
    key format pre_fetch_existing_objects() uses. Returns None for anything with no single-object
    FMC equivalent (e.g. protocol tcp-udp, or an incomplete spec) -- those can never legitimately
    match an existing FMC object 1:1 anyway.
    """
    proto_l = (obj.get("protocol") or "").lower()
    if proto_l in ("tcp", "udp"):
        op, val = obj.get("port_operator"), obj.get("port_value")
        if not op or val is None:
            return None
        fmc_type = "TCPPortObject" if proto_l == "tcp" else "UDPPortObject"
        port_val = val.replace(" ", "-") if op == "range" else val
        return f"{fmc_type}:{port_val}"
    if proto_l in ("icmp", "icmp6"):
        fmc_type = "ICMPV4Object" if proto_l == "icmp" else "ICMPV6Object"
        return f"{fmc_type}:{obj.get('icmp_type')}:{obj.get('icmp_code')}"
    if proto_l and proto_l != "tcp-udp":
        return f"ProtocolPortObject:{obj.get('protocol')}"
    return None


def _asa_group_member_signature(members):
    """Build the same sorted 'object:name' / 'literal:Type:value' signature string
    pre_fetch_existing_objects() builds for an existing FMC NetworkGroup/PortObjectGroup's
    "objects"/"literals" arrays, from an ASA parsed_data object_groups[name] member list (network
    groups) or service_groups[name]["items"] (service groups, expected to already be normalized
    to "object"/"group" entries by expand_literal_service_group_members()). FMC's own signature
    building doesn't distinguish a plain object reference from a nested-group reference (both just
    land in "objects"), so "object" and "group" ASA member types map to the same "object:<name>"
    entry here to match.
    """
    sig = []
    for m in members:
        m_type = m.get("type")
        if m_type in ("object", "group"):
            sig.append(f"object:{m.get('value')}")
        elif m_type == "host":
            sig.append(f"literal:Host:{m.get('value')}")
        elif m_type == "subnet":
            ip, mask = m.get("ip"), m.get("mask")
            try:
                cidr = ipaddress.ip_network(f"{ip}/{mask}", strict=False).prefixlen
                sig.append(f"literal:Network:{ip}/{cidr}")
            except (ValueError, TypeError, ipaddress.AddressValueError):
                sig.append(f"literal:Network:{ip}/{mask}")
    sig.sort()
    return ",".join(sig)


def detect_same_name_value_mismatches(parsed_data, replicator):
    """Find ASA object/group names that EXACTLY match something already configured on the target
    FMC (no character sanitizing needed) but whose actual definition -- value for a
    Host/Network/Range/FQDN/port object, member set for a group -- is DIFFERENT from what's on
    the FMC.

    This matters because reusing an existing FMC object purely by name match (the normal,
    otherwise-correct behavior for a genuinely shared object) would be silently WRONG here: every
    NAT/ACL/group reference to that ASA name would end up applying the EXISTING FMC object's
    value instead of the one the ASA source config actually defines. It is entirely possible for
    an ASA config and an FMC to independently have an object/group with the identical name but
    completely different child entries (e.g. both have a "DMZ_SERVERS" group, but the ASA one and
    the FMC one contain different hosts) -- this is exactly that case.

    Returns a set of (section, name) pairs that sanitize_parsed_names() must force-rename via its
    `value_mismatch_names` parameter, even though these names need no character sanitizing.
    Read-only: does not mutate parsed_data or replicator. Only meaningful after
    replicator.pre_fetch_existing_objects() has populated existing_object_signatures (i.e. never
    triggers anything in dry-run mode, where there is no live FMC to compare against).
    """
    existing_sigs = replicator.existing_object_signatures
    if not existing_sigs:
        return set()

    mismatches = set()

    for name, obj in parsed_data.get("network_objects", {}).items():
        if name not in existing_sigs:
            continue
        asa_sig = _asa_network_object_signature(obj)
        if asa_sig is not None and asa_sig != existing_sigs[name]:
            mismatches.add(("network_objects", name))

    for name, obj in parsed_data.get("service_objects", {}).items():
        if name not in existing_sigs:
            continue
        asa_sig = _asa_service_object_signature(obj)
        if asa_sig is not None and asa_sig != existing_sigs[name]:
            mismatches.add(("service_objects", name))

    for name, members in parsed_data.get("object_groups", {}).items():
        if name not in existing_sigs:
            continue
        if _asa_group_member_signature(members) != existing_sigs[name]:
            mismatches.add(("object_groups", name))

    for name, group_info in parsed_data.get("service_groups", {}).items():
        if name not in existing_sigs:
            continue
        if _asa_group_member_signature(group_info.get("items", [])) != existing_sigs[name]:
            mismatches.add(("service_groups", name))

    return mismatches


def find_fmc_nat_rules_referencing_object(replicator, target_nat_policy_uuid, object_uuid):
    """Best-effort lookup of existing FMC NAT rules (both Auto and Manual) in the target NAT
    policy that reference the given object UUID -- used to tell the operator, in writing, what is
    ALREADY configured on the FMC using an object that a same-named-but-different ASA object was
    just force-renamed away from (see detect_same_name_value_mismatches()). This is purely
    informational: it never blocks or changes the migration. Returns a list of short
    human-readable descriptions; empty on any failure, if no target policy was given, or in
    dry-run mode (no live FMC to query).
    """
    if not target_nat_policy_uuid or replicator.dry_run:
        return []

    domain = replicator.domain_uuid
    descriptions = []

    try:
        auto_rules = replicator.get_all_items(
            f"/api/fmc_config/v1/domain/{domain}/policy/ftdnatpolicies/{target_nat_policy_uuid}"
            f"/autonatrules?expanded=true")
    except Exception:
        auto_rules = []
    for r in auto_rules:
        orig = r.get("originalNetwork") or {}
        trans = r.get("translatedNetwork") or {}
        if object_uuid in (orig.get("id"), trans.get("id")):
            descriptions.append(f"[Existing FMC Auto NAT rule] {orig.get('name', '?')} -> "
                                 f"{trans.get('name') or ('(interface)' if r.get('interfaceInTranslatedNetwork') else '?')}")

    try:
        manual_rules = replicator.get_all_items(
            f"/api/fmc_config/v1/domain/{domain}/policy/ftdnatpolicies/{target_nat_policy_uuid}"
            f"/manualnatrules?expanded=true")
    except Exception:
        manual_rules = []
    for r in manual_rules:
        ref_ids = {
            (r.get("originalSource") or {}).get("id"), (r.get("translatedSource") or {}).get("id"),
            (r.get("originalDestination") or {}).get("id"), (r.get("translatedDestination") or {}).get("id"),
        }
        if object_uuid in ref_ids:
            src = (r.get("originalSource") or {}).get("name", "any")
            dst = (r.get("originalDestination") or {}).get("name", "any")
            descriptions.append(f"[Existing FMC Manual NAT rule] {src} -> {dst}")

    return descriptions


def sanitize_parsed_names(parsed_data, reserved_names=None, value_mismatch_names=None):
    """Sanitize all object/group names in parsed_data for FMC compatibility, and guarantee the
    result is collision-free against BOTH (a) every object/group name already configured on the
    live FMC -- passed in via `reserved_names`, which push_to_fmc() populates from
    replicator.uuid_map.keys() AFTER calling replicator.pre_fetch_existing_objects() -- and (b)
    every other name produced by this same sanitize pass. Updates all cross-references (ACLs, NAT
    rules, groups) to use the final sanitized names.

    Why this matters: FMC's object namespace is effectively flat across object types (a Host and
    a NetworkGroup can't share a name any more than two Hosts can -- see how uuid_map is
    populated in FMCReplicator.pre_fetch_existing_objects()). Two different ASA names that only
    differ after character 64 (FMC's name-length limit), or that both contain an invalid
    character in a way that sanitizes to the same string, would previously silently collide: the
    second one processed overwrote the first in parsed_data's dict before any FMC payload was
    even built -- permanently losing the first object's definition and silently redirecting every
    NAT/ACL/group reference to the first object onto the second object's value instead. Never
    skipped, never warned about, just silently wrong. This is fixed by appending a numeric suffix
    ("_2", "_3", ...) whenever a sanitized name would collide with something already claimed --
    see sanitize_fmc_name().

    `value_mismatch_names` is an optional set of (section, name) pairs -- built by
    detect_same_name_value_mismatches() -- naming ASA objects/groups whose name EXACTLY matches
    something already on the live FMC (no character sanitizing needed) but whose actual
    definition (value, or group membership) is DIFFERENT. Without this, an unchanged name is
    normally left completely alone and silently reused-by-name against the existing FMC object
    (see uuid_map lookup during object creation) -- correct when the two are really the same
    object, but silently WRONG when they merely share a name: every NAT/ACL/group reference to
    that ASA name would end up applying the EXISTING (different) FMC object's value instead of
    the one the ASA config actually defines. Names in `value_mismatch_names` are therefore
    force-renamed here too, via the same numeric-suffix mechanism, even though no character
    sanitizing was needed.

    Returns a dict of original_name -> sanitized_name for any names that changed. As a side
    channel (since callers, including an existing test, expect this single dict return value),
    every de-collided/force-renamed name is ALSO recorded onto parsed_data["_sanitize_collisions"]
    as a list of (original_name, new_name, section, reason) tuples -- reason is
    "sanitize_collision" or "value_mismatch" -- and parsed_data["_sanitize_collision_nat_refs"]
    maps each such original_name to the raw ASA `nat` command line(s) that referenced it --
    captured here, before those references get rewritten below -- so push_to_fmc() can surface a
    clear, written notice (console + the migration report file) of exactly what was renamed and
    which NAT rules in the source ASA config are affected, for the operator to double-check.
    """
    reserved_names = set(reserved_names) if reserved_names is not None else set()
    value_mismatch_names = value_mismatch_names or set()
    rename_map = {}
    collisions = []  # (original_name, sanitized_name, section, reason)

    sections = ["network_objects", "service_objects", "object_groups", "service_groups"]

    # Pass 1: claim every name that needs NO sanitization AND has no value-mismatch flag first,
    # so it can never be displaced by a later-processed name, regardless of dict iteration order
    # across the four sections.
    for section in sections:
        for name in parsed_data.get(section, {}).keys():
            base = _FMC_NAME_SANITIZE_RE.sub('_', name)
            if base == name and len(base) <= 64 and (section, name) not in value_mismatch_names:
                reserved_names.add(name)

    # Pass 2: sanitize/force-rename (and de-collide against reserved_names) everything else.
    for section in sections:
        items = parsed_data.get(section, {})
        for name in list(items.keys()):
            base = _FMC_NAME_SANITIZE_RE.sub('_', name)
            needs_sanitize = not (base == name and len(base) <= 64)
            needs_value_rename = not needs_sanitize and (section, name) in value_mismatch_names
            if not needs_sanitize and not needs_value_rename:
                continue  # already claimed untouched in pass 1

            if needs_value_rename:
                # The name itself is already FMC-legal -- force a numeric suffix directly rather
                # than going through sanitize_fmc_name(), which never de-collides an unchanged
                # name (that's the normal, correct "reuse the existing object" path -- NOT what
                # we want here, since the existing object's definition doesn't match).
                sanitized, deduped = _dedupe_name(name, reserved_names)
                reason = "value_mismatch"
            else:
                sanitized, _changed, deduped = sanitize_fmc_name(name, reserved_names=reserved_names)
                reason = "sanitize_collision" if deduped else "sanitize"

            rename_map[name] = sanitized
            items[sanitized] = items.pop(name)

            if reason == "value_mismatch":
                collisions.append((name, sanitized, section, reason))
                logger.warning(f"  [SANITIZE] '{name}' has the SAME NAME as an existing FMC "
                                f"{section.replace('_', ' ')[:-1]}, but a DIFFERENT definition "
                                f"(value/membership) -- renamed to '{sanitized}' instead of "
                                f"silently reusing the existing (different) FMC object.")
            elif reason == "sanitize_collision":
                collisions.append((name, sanitized, section, reason))
                logger.warning(f"  [SANITIZE] '{name}' sanitizes to a name that collides with an "
                                f"existing FMC object or another migrated object -- renamed to "
                                f"'{sanitized}' instead of overwriting/corrupting it.")
            else:
                logger.info(f"  [SANITIZE] Renamed '{name}' -> '{sanitized}'")

    if not rename_map:
        return rename_map

    # Capture the raw ASA `nat` lines that reference any de-collided/force-renamed (not just any
    # renamed) name, BEFORE the reference-rewrite loops below mutate twice_nat's "raw" field in
    # place -- this is what push_to_fmc() shows the operator as written proof of which NAT rules
    # are affected.
    collided_names = {c[0] for c in collisions}
    collision_nat_refs = {}
    if collided_names:
        for nat_rule in parsed_data.get("twice_nat", []):
            refs = {nat_rule.get(f) for f in ("real_src", "mapped_src", "real_dst", "mapped_dst",
                                               "service_token_1", "service_token_2")}
            for hit in refs & collided_names:
                collision_nat_refs.setdefault(hit, []).append(nat_rule.get("raw", ""))
        for nat_rule in parsed_data.get("object_nat", []):
            refs = {nat_rule.get("object_name"), nat_rule.get("mapped_address")}
            for hit in refs & collided_names:
                collision_nat_refs.setdefault(hit, []).append(nat_rule.get("raw", ""))

    parsed_data["_sanitize_collisions"] = collisions
    parsed_data["_sanitize_collision_nat_refs"] = collision_nat_refs

    # Update references inside object groups
    for section in ["object_groups"]:
        for group_name, members in parsed_data.get(section, {}).items():
            for member in members:
                if member.get("type") in ("object", "group") and member.get("value") in rename_map:
                    member["value"] = rename_map[member["value"]]

    # Update references inside service groups
    for group_name, group_data in parsed_data.get("service_groups", {}).items():
        for item in group_data.get("items", []):
            if item.get("type") in ("object", "group") and item.get("value") in rename_map:
                item["value"] = rename_map[item["value"]]

    # Update Twice NAT references
    for nat_rule in parsed_data.get("twice_nat", []):
        for field in ["real_src", "mapped_src", "real_dst", "mapped_dst"]:
            if nat_rule.get(field) in rename_map:
                old_name = nat_rule[field]
                nat_rule[field] = rename_map[old_name]
                nat_rule["raw"] = nat_rule["raw"].replace(old_name, rename_map[old_name])

    # Update Object NAT references (the real object itself, and the mapped side when it's a
    # named object/group or pat-pool reference -- mapped_kind == "object"/"pat-pool". Interface-
    # kind mapped addresses have no name to rename.)
    for nat_rule in parsed_data.get("object_nat", []):
        if nat_rule.get("object_name") in rename_map:
            nat_rule["object_name"] = rename_map[nat_rule["object_name"]]
        if nat_rule.get("mapped_kind") in ("object", "pat-pool") and nat_rule.get("mapped_address") in rename_map:
            nat_rule["mapped_address"] = rename_map[nat_rule["mapped_address"]]

    # Update Twice/Manual NAT service-object references (the `service token1 token2` clause).
    for nat_rule in parsed_data.get("twice_nat", []):
        if nat_rule.get("service_token_1") in rename_map:
            nat_rule["service_token_1"] = rename_map[nat_rule["service_token_1"]]
        if nat_rule.get("service_token_2") in rename_map:
            nat_rule["service_token_2"] = rename_map[nat_rule["service_token_2"]]

    return rename_map


def translate_network_objects_to_fmc(parsed_data):
    payloads = []
    for name, obj in parsed_data.get("network_objects", {}).items():
        obj_type = obj.get("type")
        val = obj.get("value")
        fmc_type = "Host"
        fmc_val = val

        if obj_type == "subnet":
            fmc_type = "Network"
            ip = obj.get("ip")
            mask = obj.get("mask")
            try:
                cidr = ipaddress.ip_network(f"{ip}/{mask}").prefixlen
                fmc_val = f"{ip}/{cidr}"
            except (ValueError, TypeError, ipaddress.AddressValueError):
                fmc_val = f"{ip}/24"
        elif obj_type == "range":
            fmc_type = "Range"
            fmc_val = f"{obj.get('start')}-{obj.get('end')}"
        elif obj_type == "fqdn":
            fmc_type = "FQDN"
            fmc_val = val

        # Name is already sanitized if sanitize_parsed_names() was called
        payloads.append({
            "name": name,
            "type": fmc_type,
            "value": fmc_val,
            "description": f"Replicated from source configuration"
        })
    return payloads


def translate_service_objects_to_fmc(parsed_data):
    """Translate parsed_data['service_objects'] (both ASA-named objects and the synthesized
    literal-derived ones added by expand_literal_service_group_members()) into FMC object
    payloads.

    Previously this silently `continue`d (dropped) anything that wasn't TCP or UDP -- ICMP
    objects and any other IP-protocol service object (esp, gre, eigrp, a raw protocol number,
    etc.) vanished with no log entry at all. Now every protocol the parser recognizes gets a
    best-effort FMC payload; the only remaining silent-ish case (standalone `object service`
    with protocol tcp-udp) is explicitly logged rather than dropped quietly, because it has no
    single FMC object equivalent under this tool's 1-name-to-1-object mapping.
    """
    payloads = []
    for name, obj in parsed_data.get("service_objects", {}).items():
        proto_l = (obj.get("protocol") or "").lower()

        if proto_l in ("tcp", "udp"):
            op = obj.get("port_operator")
            val = obj.get("port_value")
            if not op or val is None:
                # e.g. a bare "service tcp" with no destination clause -- nothing to build a
                # meaningful FMC port object from.
                logger.warning(f"  [SERVICE OBJECT] '{name}': {proto_l} with no destination port "
                                f"clause has no FMC port-object equivalent and was NOT migrated.")
                continue
            fmc_type = "TCPPortObject" if proto_l == "tcp" else "UDPPortObject"
            port_val = val.replace(" ", "-") if op == "range" else val
            payloads.append({
                "name": name,
                "type": fmc_type,
                "port": port_val,
                "description": "Replicated from source configuration"
            })
        elif proto_l in ("icmp", "icmp6"):
            fmc_type = "ICMPV4Object" if proto_l == "icmp" else "ICMPV6Object"
            payload = {
                "name": name,
                "type": fmc_type,
                "description": "Replicated from source configuration"
            }
            if obj.get("icmp_type") not in (None, ""):
                payload["icmpType"] = obj["icmp_type"]
            if obj.get("icmp_code") not in (None, ""):
                payload["code"] = obj["icmp_code"]
            payloads.append(payload)
        elif proto_l == "tcp-udp":
            # A standalone `object service` (not a group member) with protocol tcp-udp has no
            # single FMC object type -- it would need two objects (TCP + UDP), and every
            # NAT/ACL/group reference to this one ASA name would need to fan out to both, which
            # this tool's simple name->single-UUID mapping does not support. Flagged rather than
            # guessed. (Inside an object-group service, the same case IS handled correctly --
            # see expand_literal_service_group_members, which fans a tcp-udp member out to two
            # separate group entries.)
            logger.warning(f"  [SERVICE OBJECT] '{name}' uses protocol tcp-udp as a standalone "
                            f"object service -- FMC has no single equivalent object type; this "
                            f"was NOT migrated. Split it into separate TCP/UDP objects if needed.")
        elif proto_l:
            payloads.append({
                "name": name,
                "type": "ProtocolPortObject",
                "protocol": obj.get("protocol"),
                "description": "Replicated from source configuration"
            })
    return payloads


def translate_network_groups_to_fmc(parsed_data):
    payloads = []
    for group_name, members in parsed_data.get("object_groups", {}).items():
        objects_list = []
        literals_list = []
        
        for m in members:
            m_type = m.get("type")
            m_val = m.get("value")
            
            if m_type == "object":
                objects_list.append({
                    "name": m_val,
                    "type": "Host" 
                })
            elif m_type == "host":
                literals_list.append({
                    "type": "Host",
                    "value": m_val
                })
            elif m_type == "subnet":
                ip = m.get("ip")
                mask = m.get("mask")
                try:
                    cidr = ipaddress.ip_network(f"{ip}/{mask}").prefixlen
                    val_str = f"{ip}/{cidr}"
                except (ValueError, TypeError, ipaddress.AddressValueError):
                    val_str = f"{ip}/24"
                literals_list.append({
                    "type": "Network",
                    "value": val_str
                })
            elif m_type == "group":
                objects_list.append({
                    "name": m_val,
                    "type": "NetworkGroup"
                })
                
        payload = {
            "name": group_name,
            "type": "NetworkGroup",
            "description": f"Replicated from source configuration"
        }
        if objects_list:
            payload["objects"] = objects_list
        if literals_list:
            payload["literals"] = literals_list
            
        payloads.append(payload)
    return payloads


def translate_service_groups_to_fmc(parsed_data):
    """Translate parsed_data['service_groups'] into FMC PortObjectGroup payloads.

    Previously this only handled the "group" (nested group-object) member type -- "port"
    (port-object eq/range) and "service" (service-object ... destination ...) members, which
    make up the vast majority of real object-group service definitions, were silently ignored,
    so any group containing them was pushed to FMC as an empty PortObjectGroup.

    This function now expects to run AFTER expand_literal_service_group_members(), which
    rewrites every literal "port"/"service" member (and the "service_ref" named-reference
    member) into a uniform {"type": "object", "value": <name>} reference -- exactly like a
    "group" member, just pointing at a TCPPortObject/UDPPortObject/ICMPV4Object/ICMPV6Object/
    ProtocolPortObject instead of another PortObjectGroup. That means every member type the
    parser produces ends up handled here via exactly two branches: "object" and "group".

    Member references are emitted here as {"name": ..., "type": ...}; push_to_fmc() resolves
    "name" to the real FMC "id" via _resolve_group_object_ids() once the referenced objects have
    actually been created (FMC's PortObjectGroup API requires id-based references, not name).
    """
    payloads = []
    for group_name, group_info in parsed_data.get("service_groups", {}).items():
        objects_list = []
        for item in group_info.get("items", []):
            i_type = item.get("type")
            if i_type == "group":
                objects_list.append({
                    "name": item.get("value"),
                    "type": "PortObjectGroup"
                })
            elif i_type == "object":
                ref_name = item.get("value")
                objects_list.append({
                    "name": ref_name,
                    "type": _resolve_fmc_service_type(parsed_data, ref_name)
                })
            # Any other item shape at this point was already logged as unresolved by
            # expand_literal_service_group_members() and is intentionally omitted here rather
            # than guessed at.
        payload = {
            "name": group_name,
            "type": "PortObjectGroup",
            "description": "Replicated from source configuration"
        }
        if objects_list:
            payload["objects"] = objects_list

        payloads.append(payload)
    return payloads


def generate_asa_replication_cli(parsed_data):
    commands = []
    commands.append("! ===========================================================================")
    commands.append("! Replicated Cisco ASA Configuration")
    commands.append("! ===========================================================================")
    commands.append("")

    for name, obj in parsed_data.get("network_objects", {}).items():
        commands.append(f"object network {name}")
        obj_type = obj.get("type")
        if obj_type == "host":
            commands.append(f"  host {obj.get('value')}")
        elif obj_type == "subnet":
            commands.append(f"  subnet {obj.get('ip')} {obj.get('mask')}")
        elif obj_type == "range":
            commands.append(f"  range {obj.get('start')} {obj.get('end')}")
        elif obj_type == "fqdn":
            commands.append(f"  fqdn v4 {obj.get('value')}")
    commands.append("")

    for name, obj in parsed_data.get("service_objects", {}).items():
        commands.append(f"object service {name}")
        spec_str = _format_service_spec_cli(
            obj.get("protocol"), obj.get("port_operator"), obj.get("port_value"),
            obj.get("source_operator"), obj.get("source_value"),
            obj.get("icmp_type"), obj.get("icmp_code"))
        commands.append(f"  service {spec_str}")
    commands.append("")

    for name, members in parsed_data.get("object_groups", {}).items():
        commands.append(f"object-group network {name}")
        for m in members:
            m_type = m.get("type")
            if m_type == "host":
                commands.append(f"  network-object host {m.get('value')}")
            elif m_type == "object":
                commands.append(f"  network-object object {m.get('value')}")
            elif m_type == "subnet":
                commands.append(f"  network-object {m.get('ip')} {m.get('mask')}")
            elif m_type == "group":
                commands.append(f"  group-object {m.get('value')}")
    commands.append("")

    for name, info in parsed_data.get("service_groups", {}).items():
        proto_str = f" {info.get('protocol')}" if info.get('protocol') != "mixed" else ""
        commands.append(f"object-group service {name}{proto_str}")
        for item in info.get("items", []):
            i_type = item.get("type")
            if i_type == "port":
                commands.append(f"  port-object {item.get('operator')} {item.get('value')}")
            elif i_type == "service":
                spec_str = _format_service_spec_cli(
                    item.get("protocol"), item.get("operator"), item.get("value"),
                    item.get("source_operator"), item.get("source_value"),
                    item.get("icmp_type"), item.get("icmp_code"))
                commands.append(f"  service-object {spec_str}")
            elif i_type == "service_ref":
                commands.append(f"  service-object object {item.get('value')}")
            elif i_type == "group":
                commands.append(f"  group-object {item.get('value')}")
            elif i_type == "object":
                # Only reachable if generate_asa_replication_cli() is called on parsed_data
                # AFTER expand_literal_service_group_members() has already run (push_to_fmc's
                # in-place mutation) -- e.g. re-generating CLI text from a post-push state.
                commands.append(f"  service-object object {item.get('value')}")
    commands.append("")

    for acl_name, rules in parsed_data.get("acls", {}).items():
        for r in rules:
            commands.append(f"access-list {acl_name} extended {r.get('raw')}")
    commands.append("")

    for map_name, seqs in parsed_data.get("route_maps", {}).items():
        for seq, details in seqs.items():
            commands.append(f"route-map {map_name} {details.get('action')} {seq}")
            for m in details.get("match_clauses", []):
                commands.append(f"  match {m}")
            for s in details.get("set_clauses", []):
                commands.append(f"  set {s}")
    
    for intf, map_name in parsed_data.get("interface_pbr", {}).items():
        commands.append(f"interface {intf}")
        commands.append(f"  policy-route route-map {map_name}")
    commands.append("")

    for nat in parsed_data.get("twice_nat", []):
        commands.append(nat.get("raw"))
    commands.append("")

    for route in parsed_data.get("routes", []):
        if route.get("gateway") == route.get("interface"):
            commands.append(f"route {route.get('interface')} {route.get('network')} {route.get('mask')} {route.get('metric')}")
        else:
            commands.append(f"route {route.get('interface')} {route.get('network')} {route.get('mask')} {route.get('gateway')} {route.get('metric')}")
            
    return "\n".join(commands)


def translate_to_terraform(parsed_data, zone_map=None, nat_policy_uuid=None):
    hcl = []
    hcl.append("# ===========================================================================")
    hcl.append("# Terraform Cisco FMC Configuration")
    hcl.append("# ===========================================================================")
    hcl.append("")
    
    hcl.append("""variable "fmc_username" { type = string }
variable "fmc_password" { type = string }
variable "fmc_host"     { type = string }

provider "fmc" {
  fmc_username = var.fmc_username
  fmc_password = var.fmc_password
  fmc_host     = var.fmc_host
  fmc_insecure = true
}
""")

    def clean_name(name):
        return re.sub(r'[^a-zA-Z0-9_-]', '_', name)

    hcl.append("# --- Network Objects ---")
    for name, obj in parsed_data.get("network_objects", {}).items():
        obj_type = obj.get("type")
        c_name = clean_name(name)
        
        if obj_type == "host":
            hcl.append(f'resource "fmc_host_object" "{c_name}" {{')
            hcl.append(f'  name  = "{name}"')
            hcl.append(f'  value = "{obj.get("value")}"')
            hcl.append('}\n')
        elif obj_type == "subnet":
            hcl.append(f'resource "fmc_network_object" "{c_name}" {{')
            hcl.append(f'  name  = "{name}"')
            try:
                cidr = ipaddress.ip_network(f"{obj.get('ip')}/{obj.get('mask')}").prefixlen
                hcl.append(f'  value = "{obj.get("ip")}/{cidr}"')
            except (ValueError, TypeError, ipaddress.AddressValueError):
                hcl.append(f'  value = "{obj.get("ip")}/24"')
            hcl.append('}\n')
        elif obj_type == "range":
            hcl.append(f'resource "fmc_range_object" "{c_name}" {{')
            hcl.append(f'  name  = "{name}"')
            hcl.append(f'  value = "{obj.get("start")}-{obj.get("end")}"')
            hcl.append('}\n')
        elif obj_type == "fqdn":
            hcl.append(f'resource "fmc_fqdn_object" "{c_name}" {{')
            hcl.append(f'  name  = "{name}"')
            hcl.append(f'  value = "{obj.get("value")}"')
            hcl.append('  dns_resolution = "IPV4_ONLY"')
            hcl.append('}\n')

    hcl.append("# --- Service Objects ---")
    for name, obj in parsed_data.get("service_objects", {}).items():
        proto = obj.get("protocol", "").upper()
        c_name = clean_name(name)
        if proto == "TCP":
            hcl.append(f'resource "fmc_tcp_port_object" "{c_name}" {{')
            hcl.append(f'  name = "{name}"')
            hcl.append(f'  port = "{obj.get("port_value").replace(" ", "-")}"')
            hcl.append('}\n')
        elif proto == "UDP":
            hcl.append(f'resource "fmc_udp_port_object" "{c_name}" {{')
            hcl.append(f'  name = "{name}"')
            hcl.append(f'  port = "{obj.get("port_value").replace(" ", "-")}"')
            hcl.append('}\n')

    hcl.append("# --- Network Groups ---")
    for group_name, members in parsed_data.get("object_groups", {}).items():
        c_gname = clean_name(group_name)
        hcl.append(f'resource "fmc_network_group_object" "{c_gname}" {{')
        hcl.append(f'  name = "{group_name}"')
        
        for m in members:
            m_type = m.get("type")
            m_val = m.get("value")
            
            if m_type == "object":
                ref_obj = parsed_data.get("network_objects", {}).get(m_val, {})
                ref_type = ref_obj.get("type", "host")
                tf_res_type = "fmc_host_object"
                if ref_type == "subnet": tf_res_type = "fmc_network_object"
                elif ref_type == "range": tf_res_type = "fmc_range_object"
                elif ref_type == "fqdn": tf_res_type = "fmc_fqdn_object"
                
                hcl.append('  objects {')
                hcl.append(f'    id   = {tf_res_type}.{clean_name(m_val)}.id')
                hcl.append(f'    type = "{tf_res_type}"')
                hcl.append('  }')
            elif m_type == "host":
                hcl.append('  literals {')
                hcl.append(f'    value = "{m_val}"')
                hcl.append('    type  = "Host"')
                hcl.append('  }')
            elif m_type == "subnet":
                hcl.append('  literals {')
                try:
                    cidr = ipaddress.ip_network(f"{m.get('ip')}/{m.get('mask')}").prefixlen
                    hcl.append(f'    value = "{m.get("ip")}/{cidr}"')
                except (ValueError, TypeError, ipaddress.AddressValueError):
                    hcl.append(f'    value = "{m.get("ip")}/24"')
                hcl.append('    type  = "Network"')
                hcl.append('  }')
        hcl.append('}\n')

    nat_hcl = translate_nat_rules_to_terraform(
        parsed_data,
        nat_policy_ref=(f'"{nat_policy_uuid}"' if nat_policy_uuid else "var.nat_policy_id"),
        zone_map=zone_map)
    if nat_hcl:
        if not nat_policy_uuid:
            hcl.append('variable "nat_policy_id" {')
            hcl.append('  type        = string')
            hcl.append('  description = "UUID of the target FTD NAT policy (see --nat-policy-uuid)."')
            hcl.append('}\n')
        hcl.extend(nat_hcl)

    return "\n".join(hcl)


def translate_nat_rules_to_terraform(parsed_data, nat_policy_ref="var.nat_policy_id", zone_map=None):
    """Generate Terraform fmc_ftd_manual_nat_rule / fmc_ftd_auto_nat_rule resource blocks for
    every parsed Twice NAT / Object NAT rule, referencing the network/service object resources
    translate_to_terraform() already emits by LOCAL Terraform resource address (never a live FMC
    UUID -- there is no live FMC at generation time).

    Mirrors push_to_fmc()'s "8. Migrate NAT rules" section field-for-field (real/mapped src+dst,
    interface-PAT, pat-pool, service-pair resolution via the same _resolve_nat_service_pair(),
    BEFORE_AUTO/AFTER_AUTO section, static/dynamic) so this offline path and the live/tested push
    path agree on what each ASA `nat` line means. Field names verified against the real
    CiscoDevNet/terraform-provider-fmc resource docs for fmc_ftd_manual_nat_rule and
    fmc_ftd_auto_nat_rule (registry.terraform.io/providers/CiscoDevNet/fmc), not guessed.

    zone_map: the same --zone-map dict the live push uses (ASA interface name -> FMC security
    zone NAME). There's no live FMC to resolve a zone name to a UUID at generation time, so zones
    are referenced through one `data "fmc_security_zones"` block, resolved by name at
    `terraform apply` time, instead. Without --zone-map, NAT rules get no zone restriction
    (applies to any zone) -- the same fallback the live push uses when --zone-map is omitted.

    A rule this generator cannot confidently translate (a reference to an object type this
    generator doesn't emit as a resource -- ICMP/protocol service objects and service GROUPS
    aren't emitted by translate_to_terraform() at all yet -- or a named ASA service port with no
    numeric value) is never guessed at: the whole rule is skipped and reported in a single
    comment block explaining exactly why, matching this toolkit's "loud, never silent" design used
    everywhere else (see reconcile_migration.py, step*.py).
    """
    twice_nat = parsed_data.get("twice_nat") or []
    object_nat = parsed_data.get("object_nat") or []
    if not twice_nat and not object_nat:
        return []

    def clean_name(name):
        return re.sub(r'[^a-zA-Z0-9_-]', '_', name)

    TF_OBJECT_RESOURCE = {
        "Host": "fmc_host_object", "Network": "fmc_network_object",
        "Range": "fmc_range_object", "FQDN": "fmc_fqdn_object",
        "NetworkGroup": "fmc_network_group_object",
    }
    TF_SERVICE_RESOURCE = {
        "TCPPortObject": "fmc_tcp_port_object", "UDPPortObject": "fmc_udp_port_object",
    }

    def obj_ref(name):
        """HCL '<resource>.<clean_name>.id' for a network object/group name, or None if this
        name isn't a known network object/group, or its FMC type has no Terraform resource in
        this generator's output."""
        if name not in parsed_data.get("network_objects", {}) and name not in parsed_data.get("object_groups", {}):
            return None
        res = TF_OBJECT_RESOURCE.get(_resolve_fmc_object_type(parsed_data, name))
        return f"{res}.{clean_name(name)}.id" if res else None

    def svc_ref(name):
        res = TF_SERVICE_RESOURCE.get(_resolve_fmc_service_type(parsed_data, name))
        return f"{res}.{clean_name(name)}.id" if res else None

    zone_map_ci = {k.lower(): v for k, v in (zone_map or {}).items()}
    used_zone_names = set()

    def zone_ref(asa_intf):
        if not asa_intf or asa_intf.lower() == "any" or not zone_map:
            return None
        fmc_zone_name = zone_map_ci.get(asa_intf.lower())
        if not fmc_zone_name:
            return None
        used_zone_names.add(fmc_zone_name)
        return f'data.fmc_security_zones.nat_zones.items["{fmc_zone_name}"].id'

    def render(res_type, res_name, attrs):
        lines = [f'resource "{res_type}" "{res_name}" {{', f'  ftd_nat_policy_id = {nat_policy_ref}']
        for key, value, kind in attrs:
            if kind == "string":
                lines.append(f'  {key} = "{value}"')
            elif kind == "bool":
                lines.append(f'  {key} = {"true" if value else "false"}')
            elif kind == "num":
                lines.append(f'  {key} = {value}')
            else:  # "raw" -- already-formatted HCL expression (a resource/data reference)
                lines.append(f'  {key} = {value}')
        lines.append('}\n')
        return lines

    body = []
    skipped = []

    # --- Twice / Manual NAT (Section 1 / Section 3) ---
    for index, nat in enumerate(twice_nat, start=1):
        attrs = [
            ("nat_type", "DYNAMIC" if nat.get("nat_type") == "dynamic" else "STATIC", "string"),
            ("section", "AFTER_AUTO" if nat.get("section") == "after-auto" else "BEFORE_AUTO", "string"),
            ("enabled", not nat.get("inactive", False), "bool"),
        ]
        skip_reason = None
        extra_comments = []

        real_src = nat.get("real_src")
        if real_src and real_src.lower() != "any":
            ref = obj_ref(real_src)
            if not ref:
                skip_reason = f"real source '{real_src}' has no Terraform object resource"
            else:
                attrs.append(("original_source_id", ref, "raw"))

        if not skip_reason:
            src_kind = nat.get("mapped_src_kind") or ("object" if nat.get("mapped_src") else None)
            if src_kind == "interface":
                attrs.append(("pat_use_interface_address", True, "bool"))
                attrs[0] = ("nat_type", "DYNAMIC", "string")
                if nat.get("src_interface_ipv6"):
                    attrs.append(("ipv6", True, "bool"))
            elif src_kind == "pat-pool":
                ref = obj_ref(nat.get("mapped_src"))
                if not ref:
                    skip_reason = f"PAT pool '{nat.get('mapped_src')}' has no Terraform object resource"
                else:
                    attrs.append(("pat_address_object_id", ref, "raw"))
                    attrs[0] = ("nat_type", "DYNAMIC", "string")
                    opts = nat.get("src_pat_pool_options") or {}
                    if opts.get("round_robin"):
                        attrs.append(("pat_round_robin_allocation", True, "bool"))
                    if opts.get("extended"):
                        attrs.append(("pat_extended_table", True, "bool"))
            elif src_kind == "object":
                ref = obj_ref(nat.get("mapped_src"))
                if not ref:
                    skip_reason = f"mapped source '{nat.get('mapped_src')}' has no Terraform object resource"
                else:
                    attrs.append(("translated_source_id", ref, "raw"))
            if src_kind and nat.get("src_interface_pat_fallback"):
                attrs.append(("fall_through", True, "bool"))

        dst_kind = nat.get("mapped_dst_kind") or ("object" if nat.get("mapped_dst") else None)
        if not skip_reason and nat.get("real_dst"):
            real_dst = nat.get("real_dst")
            ref = obj_ref(real_dst)
            if not ref:
                skip_reason = f"destination real object '{real_dst}' has no Terraform object resource"
            else:
                attrs.append(("original_destination_id", ref, "raw"))
                if dst_kind == "interface":
                    extra_comments.append(
                        "  # NOTE: source ASA rule maps the destination to the inbound interface's own "
                        "address (\"interfaceInOriginalDestination\" on a live push) -- no confirmed "
                        "fmc_ftd_manual_nat_rule field for this; left unset, review manually.")
                else:
                    dref = obj_ref(nat.get("mapped_dst"))
                    if not dref:
                        skip_reason = f"mapped destination '{nat.get('mapped_dst')}' has no Terraform object resource"
                    else:
                        attrs.append(("translated_destination_id", dref, "raw"))
        elif not skip_reason and nat.get("dns"):
            attrs.append(("translate_dns", True, "bool"))

        if not skip_reason and nat.get("service_token_1") and nat.get("service_token_2"):
            resolved = _resolve_nat_service_pair(parsed_data, nat["service_token_1"], nat["service_token_2"],
                                                  is_dynamic=(nat.get("nat_type") == "dynamic"))
            if not resolved:
                skip_reason = (f"service objects '{nat['service_token_1']}'/'{nat['service_token_2']}' "
                                f"could not be resolved")
            else:
                is_src_xlate, real_tok, mapped_tok = resolved
                real_ref, mapped_ref = svc_ref(real_tok), svc_ref(mapped_tok)
                if not (real_ref and mapped_ref):
                    skip_reason = (f"service objects '{real_tok}'/'{mapped_tok}' are not TCP/UDP port "
                                    f"objects -- no Terraform resource for this service type yet")
                elif is_src_xlate:
                    attrs.append(("original_source_port_id", real_ref, "raw"))
                    attrs.append(("translated_source_port_id", mapped_ref, "raw"))
                else:
                    attrs.append(("original_destination_port_id", mapped_ref, "raw"))
                    attrs.append(("translated_destination_port_id", real_ref, "raw"))

        if skip_reason:
            skipped.append((f"Manual NAT rule {index}", skip_reason, nat.get("raw")))
            continue

        if nat.get("net_to_net"):
            attrs.append(("net_to_net", True, "bool"))
        if nat.get("unidirectional"):
            attrs.append(("unidirectional", True, "bool"))
        if nat.get("route_lookup"):
            attrs.append(("route_lookup", True, "bool"))
        src_zone, dst_zone = zone_ref(nat.get("src_interface")), zone_ref(nat.get("dst_interface"))
        if src_zone:
            attrs.append(("source_interface_id", src_zone, "raw"))
        if dst_zone:
            attrs.append(("destination_interface_id", dst_zone, "raw"))

        body.extend(render("fmc_ftd_manual_nat_rule", f"manual_nat_{index}", attrs))
        body.extend(extra_comments)

    # --- Object / Auto NAT (Section 2) ---
    for index, nat in enumerate(object_nat, start=1):
        if nat.get("inactive"):
            skipped.append((f"Object NAT rule {index} ('{nat.get('object_name')}')",
                             "FMC Auto NAT rules have no inactive/disabled state to mirror this ASA rule",
                             nat.get("raw")))
            continue

        real_name = nat.get("object_name")
        real_ref = obj_ref(real_name)
        if not real_ref:
            skipped.append((f"Object NAT rule {index} ('{real_name}')",
                             f"'{real_name}' has no Terraform object resource", nat.get("raw")))
            continue

        attrs = [
            ("nat_type", "STATIC" if nat.get("nat_type") == "static" else "DYNAMIC", "string"),
            ("original_network_id", real_ref, "raw"),
        ]
        if nat.get("dns"):
            attrs.append(("translate_dns", True, "bool"))
        if nat.get("route_lookup"):
            attrs.append(("route_lookup", True, "bool"))
        if nat.get("net_to_net"):
            attrs.append(("net_to_net", True, "bool"))

        kind = nat.get("mapped_kind")
        skip_reason = None
        if kind == "interface":
            attrs.append(("pat_use_interface_address", True, "bool"))
            attrs[0] = ("nat_type", "DYNAMIC", "string")
            if nat.get("interface_ipv6"):
                attrs.append(("ipv6", True, "bool"))
        elif kind == "pat-pool":
            ref = obj_ref(nat.get("mapped_address"))
            if not ref:
                skip_reason = f"PAT pool '{nat.get('mapped_address')}' has no Terraform object resource"
            else:
                attrs.append(("pat_address_object_id", ref, "raw"))
                attrs[0] = ("nat_type", "DYNAMIC", "string")
        else:
            ref = obj_ref(nat.get("mapped_address"))
            if not ref:
                skip_reason = f"mapped object '{nat.get('mapped_address')}' has no Terraform object resource"
            else:
                attrs.append(("translated_network_id", ref, "raw"))

        if skip_reason:
            skipped.append((f"Object NAT rule {index} ('{real_name}')", skip_reason, nat.get("raw")))
            continue

        if nat.get("interface_pat_fallback"):
            attrs.append(("fall_through", True, "bool"))

        if nat.get("service_protocol") and nat.get("real_port") and nat.get("mapped_port"):
            try:
                real_port_num = int(str(nat["real_port"]).strip())
                mapped_port_num = int(str(nat["mapped_port"]).strip())
            except ValueError:
                skipped.append((f"Object NAT rule {index} ('{real_name}')",
                                 f"port translation uses a named service ('{nat['real_port']}'/"
                                 f"'{nat['mapped_port']}'), not a number -- fmc_ftd_auto_nat_rule "
                                 f"requires a numeric port; the rule above was still created WITHOUT "
                                 f"port translation, review manually", nat.get("raw")))
            else:
                attrs.append(("protocol", nat["service_protocol"].upper(), "string"))
                attrs.append(("original_port", real_port_num, "num"))
                attrs.append(("translated_port", mapped_port_num, "num"))

        src_zone, dst_zone = zone_ref(nat.get("src_interface")), zone_ref(nat.get("dst_interface"))
        if src_zone:
            attrs.append(("source_interface_id", src_zone, "raw"))
        if dst_zone:
            attrs.append(("destination_interface_id", dst_zone, "raw"))

        body.extend(render("fmc_ftd_auto_nat_rule", f"auto_nat_{index}", attrs))

    out = ["# --- NAT Rules (Manual/Twice + Object/Auto) ---"]
    if used_zone_names:
        out.append('data "fmc_security_zones" "nat_zones" {')
        out.append('  items = {')
        for zn in sorted(used_zone_names):
            out.append(f'    "{zn}" = {{}}')
        out.append('  }')
        out.append('}\n')
    if skipped:
        out.append(f"# {len(skipped)} NAT rule(s) skipped or partially translated -- never silently")
        out.append(f"# dropped, see the reason for each below:")
        for label, reason, raw in skipped:
            out.append(f"#   [{label}] {reason}")
            if raw:
                out.append(f"#     source: {raw}")
        out.append("")
    out.extend(body)
    return out


def translate_to_ansible(parsed_data):
    playbook = []
    playbook.append("---")
    playbook.append("- name: Migrate Cisco Configuration to FMC")
    playbook.append("  hosts: localhost")
    playbook.append("  connection: local")
    playbook.append("  vars:")
    playbook.append("    fmc_host: \"{{ fmc_host_ip }}\"")
    playbook.append("    fmc_username: \"{{ fmc_user }}\"")
    playbook.append("    fmc_password: \"{{ fmc_pass }}\"")
    playbook.append("  tasks:")
    
    playbook.append("    # --- Network Objects ---")
    for name, obj in parsed_data.get("network_objects", {}).items():
        obj_type = obj.get("type")
        if obj_type == "host":
            playbook.append(f"    - name: Create Host Object '{name}'")
            playbook.append("      cisco.fmc.fmc_hosts:")
            playbook.append("        fmc_host: \"{{ fmc_host }}\"")
            playbook.append("        fmc_username: \"{{ fmc_username }}\"")
            playbook.append("        fmc_password: \"{{ fmc_password }}\"")
            playbook.append("        state: present")
            playbook.append("        data:")
            playbook.append(f"          name: \"{name}\"")
            playbook.append(f"          value: \"{obj.get('value')}\"")
        elif obj_type == "subnet":
            playbook.append(f"    - name: Create Network Object '{name}'")
            playbook.append("      cisco.fmc.fmc_networks:")
            playbook.append("        fmc_host: \"{{ fmc_host }}\"")
            playbook.append("        fmc_username: \"{{ fmc_username }}\"")
            playbook.append("        fmc_password: \"{{ fmc_password }}\"")
            playbook.append("        state: present")
            playbook.append("        data:")
            playbook.append(f"          name: \"{name}\"")
            try:
                cidr = ipaddress.ip_network(f"{obj.get('ip')}/{obj.get('mask')}").prefixlen
                playbook.append(f"          value: \"{obj.get('ip')}/{cidr}\"")
            except (ValueError, TypeError, ipaddress.AddressValueError):
                playbook.append(f"          value: \"{obj.get('ip')}/24\"")
        playbook.append("")
        
    playbook.append("    # --- Network Groups ---")
    for group_name, members in parsed_data.get("object_groups", {}).items():
        playbook.append(f"    - name: Create Network Group '{group_name}'")
        playbook.append("      cisco.fmc.fmc_network_groups:")
        playbook.append("        fmc_host: \"{{ fmc_host }}\"")
        playbook.append("        fmc_username: \"{{ fmc_username }}\"")
        playbook.append("        fmc_password: \"{{ fmc_password }}\"")
        playbook.append("        state: present")
        playbook.append("        data:")
        playbook.append(f"          name: \"{group_name}\"")
        
        objects_list = []
        literals_list = []
        for m in members:
            m_type = m.get("type")
            m_val = m.get("value")
            if m_type == "object":
                ref_obj = parsed_data.get("network_objects", {}).get(m_val, {})
                ref_type = "Host" if ref_obj.get("type") == "host" else "Network"
                objects_list.append({"name": m_val, "type": ref_type})
            elif m_type == "host":
                literals_list.append({"value": m_val, "type": "Host"})
            elif m_type == "subnet":
                try:
                    cidr = ipaddress.ip_network(f"{m.get('ip')}/{m.get('mask')}").prefixlen
                    val_str = f"{m.get('ip')}/{cidr}"
                except (ValueError, TypeError, ipaddress.AddressValueError):
                    val_str = f"{m.get('ip')}/24"
                literals_list.append({"value": val_str, "type": "Network"})
                
        if objects_list:
            playbook.append("          objects:")
            for o in objects_list:
                playbook.append(f"            - name: \"{o['name']}\"")
                playbook.append(f"              type: \"{o['type']}\"")
        if literals_list:
            playbook.append("          literals:")
            for l in literals_list:
                playbook.append(f"            - value: \"{l['value']}\"")
                playbook.append(f"              type: \"{l['type']}\"")
        playbook.append("")

    return "\n".join(playbook)


def _resolve_fmc_object_type(parsed_data, name):
    """Return the correct FMC object 'type' string (Host/Network/Range/FQDN/NetworkGroup) for
    an ASA object/group name, based on how it was actually parsed.

    This must never be guessed from the object's *name string* (e.g. checking whether "host"
    appears as a substring) — ASA object names are typically auto-generated as "obj_<ip>" and
    essentially never contain the word "host", so a name-substring heuristic silently mis-types
    nearly every reference as "Network" even when the underlying object is a Host. For NAT rule
    references specifically, a type mismatch against the real FMC object type is a correctness
    bug that can cause the API to reject the payload or misapply the rule.
    """
    obj = parsed_data.get("network_objects", {}).get(name)
    if obj:
        return {"host": "Host", "subnet": "Network", "range": "Range", "fqdn": "FQDN"}.get(obj.get("type"), "Network")
    if name in parsed_data.get("object_groups", {}):
        return "NetworkGroup"
    # Object not found in parsed data — shouldn't normally happen since the caller only reaches
    # here after a successful uuid_map lookup keyed by the same name, but fall back safely.
    logger.warning(f"  [TYPE] Could not resolve FMC object type for '{name}' from parsed data; defaulting to 'Network'.")
    return "Network"


def _format_service_spec_cli(protocol, dst_op=None, dst_val=None, src_op=None, src_val=None,
                              icmp_type=None, icmp_code=None):
    """Reconstruct the ASA CLI fragment for a service spec produced by
    CiscoConfigParser._parse_service_spec(), for use in generate_asa_replication_cli(). Handles
    every form the parser now recognizes (protocol-only, ICMP, source+/-destination), not just
    "<tcp|udp> destination <op> <val>".
    """
    protocol = protocol or ""
    if protocol.lower() in ("icmp", "icmp6"):
        parts = [protocol]
        if icmp_type:
            parts.append(str(icmp_type))
        if icmp_code:
            parts.append(str(icmp_code))
        return " ".join(parts)

    parts = [protocol]
    if src_op and src_val is not None:
        if src_op == "range" and "-" in str(src_val):
            a, b = str(src_val).split("-", 1)
            parts += ["source", "range", a, b]
        else:
            parts += ["source", src_op, str(src_val)]
    if dst_op and dst_val is not None:
        if dst_op == "range" and "-" in str(dst_val):
            a, b = str(dst_val).split("-", 1)
            parts += ["destination", "range", a, b]
        else:
            parts += ["destination", dst_op, str(dst_val)]
    return " ".join(parts)


def _service_value_key_from_object(obj):
    """Build the same value-based dedup key used by expand_literal_service_group_members() for
    an already-named parsed_data['service_objects'] entry, so a literal group member that
    matches an existing named object's value reuses that name instead of creating a duplicate.
    """
    protocol = (obj.get("protocol") or "").lower()
    if protocol in ("tcp", "udp"):
        op, val = obj.get("port_operator"), obj.get("port_value")
        if op and val is not None:
            return f"{protocol.upper()}:{op}:{val}"
        return None
    if protocol in ("icmp", "icmp6"):
        return f"{protocol.upper()}:{obj.get('icmp_type')}:{obj.get('icmp_code')}"
    if protocol:
        return f"PROTO:{protocol}"
    return None


def _synth_service_name(fmc_kind, spec):
    """Deterministic, FMC-safe name for an auto-materialized service object (see
    expand_literal_service_group_members). Prefixed with AUTO_SVC_ so it's never mistaken for a
    name that came from the source ASA config.
    """
    protocol = (spec.get("protocol") or "unk").upper()
    if fmc_kind in ("TCPPortObject", "UDPPortObject"):
        op = (spec.get("port_operator") or "eq").upper()
        val = str(spec.get("port_value") or "").replace(" ", "_").replace("-", "_")
        base = f"AUTO_SVC_{protocol}_{op}_{val}"
    elif fmc_kind in ("ICMPV4Object", "ICMPV6Object"):
        t = spec.get("icmp_type") or "any"
        c = spec.get("icmp_code")
        suffix = f"_{t}_{c}" if c else f"_{t}"
        base = f"AUTO_SVC_ICMP{'6' if fmc_kind == 'ICMPV6Object' else ''}{suffix}"
    else:
        base = f"AUTO_SVC_PROTO_{protocol}"
    return sanitize_fmc_name(base)[0]


def expand_literal_service_group_members(parsed_data):
    """Materialize a named, deduplicated FMC service object for every LITERAL (unnamed) member
    of every `object-group service` group, and rewrite the member in place to a
    {"type": "object", "value": <name>} reference -- exactly like an ASA `service-object object
    X` reference.

    Why this exists: ASA `object-group service` groups can contain inline literal specs --
    `port-object eq/range ...` (only inside a tcp/udp/tcp-udp-qualified group) and
    `service-object <protocol> [source ...] [destination ...]` / `service-object icmp[6] [...]`
    (inside an unqualified group) -- with no backing named object anywhere in the source config.
    FMC's PortObjectGroup API has no literal-member equivalent: every member must be a reference
    (id + type) to a separately-created, named TCPPortObject / UDPPortObject / ICMPV4Object /
    ICMPV6Object / ProtocolPortObject (confirmed against Cisco's own accepted PortObjectGroup POST
    body, which only ever contains an "objects" array of {id, type} references -- unlike
    NetworkGroup, there is no "literals" array for this endpoint). Previously,
    translate_service_groups_to_fmc() only handled the "group" (nested group-object) member type
    and silently dropped every "port"/"service" literal -- this function is what makes those
    members translatable at all, by giving them a real, referenceable FMC object first.

    Must run BEFORE sanitize_parsed_names() and before translate_service_objects_to_fmc() /
    translate_service_groups_to_fmc(). Mutates parsed_data in place. Returns a list of
    (group_name, item) pairs that could not be confidently translated (e.g. a source-port-only
    clause with no FMC port-object equivalent) -- these are logged loudly, never silently
    dropped.
    """
    service_objects = parsed_data.setdefault("service_objects", {})
    service_groups = parsed_data.get("service_groups", {})
    if not service_groups:
        return []

    value_to_name = {}
    for name, obj in service_objects.items():
        vk = _service_value_key_from_object(obj)
        if vk:
            value_to_name.setdefault(vk, name)

    unresolved = []

    def get_or_create(value_key, fmc_kind, spec):
        existing = value_to_name.get(value_key)
        if existing:
            return existing
        base = _synth_service_name(fmc_kind, spec)
        synth_name = base
        n = 2
        while synth_name in service_objects:
            synth_name = f"{base}_{n}"
            n += 1
        service_objects[synth_name] = spec
        value_to_name[value_key] = synth_name
        return synth_name

    def blank_spec(protocol, **overrides):
        spec = {
            "protocol": protocol, "port_operator": None, "port_value": None,
            "source_operator": None, "source_value": None,
            "icmp_type": None, "icmp_code": None,
        }
        spec.update(overrides)
        return spec

    for group_name, group_info in service_groups.items():
        group_protocol = (group_info.get("protocol") or "").lower()
        if group_protocol == "mixed":
            group_protocol = ""
        new_items = []

        for item in group_info.get("items", []):
            i_type = item.get("type")

            if i_type in ("object", "group"):
                new_items.append(item)
                continue

            if i_type == "service_ref":
                new_items.append({"type": "object", "value": item.get("value")})
                continue

            if i_type == "port":
                # Only valid inside a protocol-qualified group (tcp/udp/tcp-udp header).
                protocols = ["tcp", "udp"] if group_protocol == "tcp-udp" else [group_protocol or "tcp"]
                op, val = item.get("operator"), item.get("value")
                for proto in protocols:
                    vk = f"{proto.upper()}:{op}:{val}"
                    fmc_kind = "TCPPortObject" if proto == "tcp" else "UDPPortObject"
                    spec = blank_spec(proto, port_operator=op, port_value=val)
                    new_items.append({"type": "object", "value": get_or_create(vk, fmc_kind, spec)})
                continue

            if i_type == "service":
                protocol = (item.get("protocol") or "").lower()
                dst_op, dst_val = item.get("operator"), item.get("value")
                src_op, src_val = item.get("source_operator"), item.get("source_value")
                icmp_type, icmp_code = item.get("icmp_type"), item.get("icmp_code")

                if protocol in ("tcp", "udp", "tcp-udp"):
                    if not dst_op and src_op:
                        logger.warning(
                            f"  [SERVICE GROUP] '{group_name}': service-object with a SOURCE port "
                            f"only ({protocol} source {src_op} {src_val}) has no FMC port-object "
                            f"equivalent and was NOT migrated -- review manually.")
                        unresolved.append((group_name, item))
                        continue
                    protocols = ["tcp", "udp"] if protocol == "tcp-udp" else [protocol]
                    for proto in protocols:
                        fmc_kind = "TCPPortObject" if proto == "tcp" else "UDPPortObject"
                        if dst_op:
                            vk = f"{proto.upper()}:{dst_op}:{dst_val}"
                            spec = blank_spec(proto, port_operator=dst_op, port_value=dst_val)
                        else:
                            # Bare protocol, no ports at all (matches any tcp/udp port). FMC has
                            # no "any port" literal here; the closest faithful equivalent is a
                            # ProtocolPortObject for that protocol.
                            vk = f"PROTO:{proto}"
                            fmc_kind = "ProtocolPortObject"
                            spec = blank_spec(proto)
                        new_items.append({"type": "object", "value": get_or_create(vk, fmc_kind, spec)})
                    continue

                if protocol in ("icmp", "icmp6"):
                    vk = f"{protocol.upper()}:{icmp_type}:{icmp_code}"
                    fmc_kind = "ICMPV4Object" if protocol == "icmp" else "ICMPV6Object"
                    spec = blank_spec(protocol, icmp_type=icmp_type, icmp_code=icmp_code)
                    new_items.append({"type": "object", "value": get_or_create(vk, fmc_kind, spec)})
                    continue

                # Any other named/numbered IP protocol (esp, gre, ah, eigrp, ospf, ip, 50, ...).
                vk = f"PROTO:{protocol}"
                spec = blank_spec(protocol)
                new_items.append({"type": "object", "value": get_or_create(vk, "ProtocolPortObject", spec)})
                continue

            logger.warning(f"  [SERVICE GROUP] '{group_name}': unrecognized member {item!r} was "
                            f"NOT migrated -- review manually.")
            unresolved.append((group_name, item))

        group_info["items"] = new_items

    if unresolved:
        affected_groups = len({g for g, _ in unresolved})
        logger.warning(f"[SERVICE GROUP] {len(unresolved)} service-group member(s) across "
                        f"{affected_groups} group(s) could not be translated to an FMC object -- "
                        f"see warnings above. Those groups will be created on FMC with FEWER "
                        f"members than the source ASA config.")
    return unresolved


def _resolve_fmc_service_type(parsed_data, name):
    """Return the FMC object 'type' string for an ASA service-object/group name, based on how it
    was parsed (mirrors _resolve_fmc_object_type() for network objects/groups).
    """
    obj = parsed_data.get("service_objects", {}).get(name)
    if obj:
        proto = (obj.get("protocol") or "").lower()
        if proto == "tcp":
            return "TCPPortObject"
        if proto == "udp":
            return "UDPPortObject"
        if proto == "icmp":
            return "ICMPV4Object"
        if proto == "icmp6":
            return "ICMPV6Object"
        if proto:
            return "ProtocolPortObject"
    if name in parsed_data.get("service_groups", {}):
        return "PortObjectGroup"
    logger.warning(f"  [TYPE] Could not resolve FMC service-object type for '{name}' from parsed "
                    f"data; defaulting to 'TCPPortObject'.")
    return "TCPPortObject"


def _resolve_group_object_ids(payloads, uuid_map, label):
    """FMC group 'objects' array members must be referenced by id, not name (confirmed against
    Cisco's own accepted PortObjectGroup POST body: {"type": "...", "id": "..."} -- no "literals"
    or name-only form exists for that endpoint). translate_network_groups_to_fmc() and
    translate_service_groups_to_fmc() build their "objects" list with "name" (needed by the
    offline Terraform/Ansible output, which addresses resources by name) — this resolves each
    member's real FMC id from uuid_map (populated by the object-creation step that always runs
    immediately before group creation in push_to_fmc) before the payload is POSTed.

    A member whose id can't be resolved (its underlying object failed to create, or was skipped)
    is dropped from the group instead of being posted with a dangling/invalid reference, and
    logged loudly so the gap is visible in the migration report instead of causing an opaque
    FMC 400 error or a group that's silently missing a member.
    """
    for payload in payloads:
        objs = payload.get("objects")
        if not objs:
            continue
        resolved = []
        for o in objs:
            ref_name = o.get("name")
            uuid = uuid_map.get(ref_name)
            if not uuid:
                logger.warning(f"  [{label}] Group '{payload.get('name')}': member '{ref_name}' "
                                f"has no FMC UUID (its object was not created) -- omitted from "
                                f"the group instead of posted with a dangling reference.")
                continue
            resolved.append({"id": uuid, "type": o.get("type")})
        if resolved:
            payload["objects"] = resolved
        else:
            payload.pop("objects", None)
    return payloads


def _post_groups_in_dependency_order(replicator, payloads, endpoint_path, category, group_type_name):
    """POST group payloads in dependency order so a group that nests another NEW group of the
    same kind (a network group containing a "group-object" reference to another network group,
    or a service group nesting another service group) is only created after that nested group
    already has a real FMC UUID.

    Without this, a single bulk POST of every new group at once can't satisfy
    _resolve_group_object_ids() for a group that references a *sibling* new group, because
    id-resolution has to happen before any of them are actually posted -- the referenced
    sibling's UUID simply doesn't exist yet. That previously showed up as a silently dropped
    nested-group member (found via TestServiceObjectGroupTranslation while fixing the
    port/service-literal drop bug: OG_SVC_MIXED_2 nests OG_OTHER_SVC_GROUP_2, both new).

    ASA does not allow a group to reference itself directly or indirectly, so the nesting graph
    among `payloads` is a DAG; this does a simple layered topological sort (Kahn's algorithm) and
    issues one bulk POST per layer, so every dependency is resolved by the time its dependents
    are posted.
    """
    remaining = {p["name"]: p for p in payloads}
    batch_num = 0
    while remaining:
        batch_num += 1
        ready = []
        for name, payload in remaining.items():
            deps = [o.get("name") for o in payload.get("objects", []) if o.get("type") == group_type_name]
            unmet = [d for d in deps if d in remaining and d != name]
            if not unmet:
                ready.append(name)
        if not ready:
            # A cycle (shouldn't happen for a valid ASA config) or an unexpected payload shape --
            # post everything left as-is rather than hang, and say so loudly.
            logger.warning(f"  [{category}] {len(remaining)} group(s) have unresolved circular "
                            f"nested-group references and will be posted as-is (some nested "
                            f"members may not resolve): {list(remaining.keys())}")
            ready = list(remaining.keys())

        batch_payloads = [remaining.pop(name) for name in ready]
        _resolve_group_object_ids(batch_payloads, replicator.uuid_map, category)
        if batch_num > 1:
            logger.info(f"  [{category}] Posting nested-group dependency batch {batch_num} "
                        f"({len(batch_payloads)} group(s))...")
        replicator.post_objects_bulk(endpoint_path, batch_payloads, category)


def _looks_like_ip_literal(value):
    """True if value parses as a bare IPv4/IPv6 address or CIDR network (not a name)."""
    if not value:
        return False
    try:
        if "/" in value:
            ipaddress.ip_network(value, strict=False)
        else:
            ipaddress.ip_address(value)
        return True
    except (ValueError, TypeError):
        return False


def expand_literal_nat_addresses(parsed_data):
    """Auto-materialize a named FMC Host/Network object for every INLINE IP-address literal used
    directly in a `nat` command's mapped/real address (e.g. Object NAT's
    `nat (inside,outside) static 10.2.2.2 dns`), instead of a named object/group reference.

    ASA allows an inline IP literal here (see "Configuring Static NAT..." in the Network Object
    NAT guide: "mapped_inline_ip"). FMC's Auto/Manual NAT rule schema does not -- originalNetwork/
    translatedNetwork/originalSource/etc. are always {id, type} references to a real object,
    never an inline value (confirmed against the FMC API's AutoNatRules/ManualNatRules classes,
    whose original_network()/translated_source()/etc. helpers only ever resolve objects by name).
    Without this, any object NAT rule using an inline mapped IP (a common, concise ASA idiom) would
    have no object to reference and would be silently skipped by push_to_fmc's uuid_map lookup.

    Must run BEFORE sanitize_parsed_names() and before push_to_fmc() resolves NAT rule endpoints.
    Mutates parsed_data in place: adds synthesized Host objects to network_objects, and rewrites
    the *_address/mapped_src/mapped_dst fields that were literals to reference them by name
    instead -- exactly like any other named object reference from here on.
    """
    net_objs = parsed_data.setdefault("network_objects", {})
    value_to_name = {}
    for name, obj in net_objs.items():
        if obj.get("type") == "host":
            value_to_name.setdefault(f"Host:{obj.get('value')}", name)

    def get_or_create(ip_literal):
        key = f"Host:{ip_literal}"
        existing = value_to_name.get(key)
        if existing:
            return existing
        base = sanitize_fmc_name(f"AUTO_NAT_HOST_{ip_literal}")[0]
        name = base
        n = 2
        while name in net_objs:
            name = f"{base}_{n}"
            n += 1
        net_objs[name] = {"type": "host", "value": ip_literal}
        value_to_name[key] = name
        return name

    def maybe_replace(entry, kind_key, value_key):
        if entry.get(kind_key) == "object" and _looks_like_ip_literal(entry.get(value_key)):
            entry[value_key] = get_or_create(entry[value_key])

    for nat in parsed_data.get("object_nat", []):
        maybe_replace(nat, "mapped_kind", "mapped_address")

    for nat in parsed_data.get("twice_nat", []):
        maybe_replace(nat, "mapped_src_kind", "mapped_src")
        maybe_replace(nat, "mapped_dst_kind", "mapped_dst")
        # real_src/real_dst are documented as object/group/"any" only (never an inline literal)
        # for Twice NAT, but resolved defensively for robustness in case a source config uses one
        # anyway -- treated the same way if it happens to parse as a bare IP.
        if _looks_like_ip_literal(nat.get("real_src")):
            nat["real_src"] = get_or_create(nat["real_src"])
        if _looks_like_ip_literal(nat.get("real_dst")):
            nat["real_dst"] = get_or_create(nat["real_dst"])


def _resolve_nat_service_pair(parsed_data, token1, token2, is_dynamic):
    """Determine which of the two positional service-object tokens in a Twice NAT `service`
    clause is the REAL port spec and which is the MAPPED port spec, and whether this is a
    source-port or destination-port translation.

    The ASA CLI syntax is genuinely ambiguous by position alone (Cisco's own docs: "you should
    specify either the source or the destination port for both service objects"); this resolves
    it by inspecting how each referenced service object was actually DEFINED (source vs
    destination clause -- see CiscoConfigParser._parse_service_spec), matching Cisco's own
    documented convention that objects used for source-port translation are defined with a
    `service tcp source ...` clause and objects used for destination-port translation are defined
    with `service tcp destination ...` (see "(Optional) Adding Service Objects for Real and
    Mapped Ports" in the ASA Twice NAT configuration guide).

    Dynamic source NAT never supports source port translation (per the same guide: "Source
    Dynamic NAT/PAT does not support port translation"), so a `service` clause on a dynamic rule
    is always destination-port translation, order (mapped, real).

    Returns (is_source_translation, real_token, mapped_token), or None if neither token resolves
    to a known service object at all (can't determine intent -- caller should skip and warn
    rather than guess).
    """
    svc_objs = parsed_data.get("service_objects", {})
    obj1 = svc_objs.get(token1)
    obj2 = svc_objs.get(token2)
    if obj1 is None and obj2 is None:
        return None

    def is_source_spec(o):
        return bool(o) and o.get("source_operator") and not o.get("port_operator")

    if not is_dynamic and (is_source_spec(obj1) or is_source_spec(obj2)):
        return True, token1, token2  # service real_obj mapped_obj
    return False, token2, token1      # service mapped_obj real_obj (also the sole dynamic case)


def _build_pat_options(parsed_data, replicator, pool_name, opts):
    """Build an FMC patOptions dict from a parsed pat-pool clause. Returns None if the pool
    object itself doesn't have a resolvable FMC UUID yet (caller should skip and warn).
    """
    pool_uuid = replicator.uuid_map.get(pool_name)
    if not pool_uuid:
        return None
    pool_type = _resolve_fmc_object_type(parsed_data, pool_name)
    opts = opts or {}
    return {
        "patPoolAddress": {"id": pool_uuid, "type": pool_type},
        "interfacePat": False,
        "includeReserve": bool(opts.get("include_reserve")),
        "roundRobin": bool(opts.get("round_robin")),
        "extendedPat": bool(opts.get("extended")),
        "flatPortRange": bool(opts.get("flat")),
    }


def push_to_fmc(parsed_data, replicator, parsed_zone_map=None, target_nat_policy_uuid=None,
                target_acp_uuid=None, dedupe_by_value=False):
    """Run the full translate-and-push pipeline against `replicator`. Mutates parsed_data in
    place (sanitizes/renames names, expands literal members, rewrites cross-references) --
    after this returns, parsed_data reflects EXACTLY what was (or, in plan mode, would be) sent
    to FMC.

    Returns None on an authentication failure (nothing else happened). Otherwise returns a dict
    with `rename_map`, `name_collisions` (list of (original, new_name, section, reason)),
    `name_collision_nat_refs` (original_name -> [ASA raw NAT line, ...]),
    `name_collision_fmc_refs` (original_name -> [FMC NAT rule description, ...], value_mismatch
    entries only), and `report_path` (the migration/plan report file just written) -- used by
    migrate_plan.py to build its proposed-changes summary and plan file without recomputing
    anything push_to_fmc already figured out.
    """
    # Guard: skip authenticate() if we already have a valid token (credentials are cleared after first auth)
    if not replicator.token and not replicator.authenticate():
        logger.error("FMC authentication failed. Cannot push configuration.")
        return None

    # 1. Fetch FMC Version
    replicator.fmc_version = replicator.get_fmc_version()

    # 1a. Pre-cache existing objects/zones from the live FMC BEFORE any name sanitization. This
    # used to run AFTER sanitize_parsed_names(), which meant the sanitizer had no idea what names
    # already existed on the FMC and could produce a truncated/sanitized name that collided with
    # one of them (or with another object in the same batch) -- see sanitize_parsed_names() for
    # the full explanation. Moved up so replicator.uuid_map is populated in time to be passed in
    # as the sanitizer's reserved-name set.
    replicator.pre_fetch_existing_objects()

    # 1b. Sanitize object/group names for FMC compatibility (strips '.', '@', '/', ':' etc.,
    # truncates to 64 chars, and de-collides against every existing FMC name plus every other
    # name in this same batch — see sanitize_fmc_name()/sanitize_parsed_names()). This MUST run
    # before anything builds create payloads. It previously only ran on paths that called it
    # explicitly and was never invoked from this live-push path at all: real ASA configs name
    # network objects things like "obj_10.32.5.199" (containing dots), which FMC's object-name
    # validation rejects. Without this call here, every single network/service object creation on
    # a live push would fail against a real config, even though --dry-run (which never talks to
    # the FMC API) would show no problem at all and give false confidence.
    # 1c. Expand literal (unnamed) service-group members -- port-object/service-object entries
    # with an inline protocol+port spec, as opposed to a named `service-object object X`
    # reference -- into synthesized, deduplicated named FMC service objects, and rewrite each
    # group to reference them by name. MUST run before sanitize_parsed_names() (so synthesized
    # names go through the same sanitation) and before translate_service_objects_to_fmc() /
    # translate_service_groups_to_fmc(). See expand_literal_service_group_members() for why this
    # step exists: without it, most real object-group service definitions are pushed to FMC as
    # empty PortObjectGroups.
    expand_literal_service_group_members(parsed_data)

    # 1d. Same idea as above but for inline IP-literal NAT mapped/real addresses (Object NAT's
    # `nat ... static 10.2.2.2` form) -- see expand_literal_nat_addresses() for why this is
    # required (FMC NAT rule endpoints always need an object reference, never an inline value).
    expand_literal_nat_addresses(parsed_data)

    # 1e. Detect ASA objects/groups whose name EXACTLY matches something already on the target
    # FMC but whose actual value/membership is DIFFERENT -- see
    # detect_same_name_value_mismatches() for why silently reusing the existing FMC object by
    # name in this case would be wrong. Must run before sanitize_parsed_names() (which is what
    # actually performs the force-rename) and after pre_fetch_existing_objects() (step 1a) has
    # populated replicator.existing_object_signatures. A snapshot of the PRE-existing uuid_map is
    # kept here too, so the FMC-side NAT lookup below can still resolve each renamed name's
    # original (unrenamed) UUID even after sanitize_parsed_names has moved the ASA object under a
    # new name.
    pre_existing_uuids = dict(replicator.uuid_map)
    value_mismatch_names = detect_same_name_value_mismatches(parsed_data, replicator)

    rename_map = sanitize_parsed_names(parsed_data, reserved_names=replicator.uuid_map.keys(),
                                        value_mismatch_names=value_mismatch_names)
    name_collisions = parsed_data.pop("_sanitize_collisions", [])
    name_collision_nat_refs = parsed_data.pop("_sanitize_collision_nat_refs", {})
    if rename_map:
        logger.info(f"Sanitized {len(rename_map)} object/group name(s) for FMC compatibility.")
    name_collision_fmc_refs = {}  # original_name -> [description, ...], value_mismatch entries only
    if name_collisions:
        logger.warning(f"\n{'!' * 70}\n{len(name_collisions)} object/group name(s) required "
                        f"renaming to avoid overwriting/corrupting an existing or another "
                        f"migrated object. Review these before trusting the migration:")
        for original, new_name, section, reason in name_collisions:
            if reason == "value_mismatch":
                logger.warning(f"  '{original}' ({section}) -> renamed to '{new_name}' "
                                f"(SAME NAME as an existing FMC object, but DIFFERENT definition)")
            else:
                logger.warning(f"  '{original}' ({section}) -> renamed to '{new_name}' "
                                f"(sanitized name collided with an existing/other object)")
            for raw in name_collision_nat_refs.get(original, []):
                logger.warning(f"      referenced by this ASA NAT line: {raw}")
            if reason == "value_mismatch":
                existing_uuid = pre_existing_uuids.get(original)
                fmc_refs = find_fmc_nat_rules_referencing_object(replicator, target_nat_policy_uuid, existing_uuid) \
                    if existing_uuid else []
                name_collision_fmc_refs[original] = fmc_refs
                if fmc_refs:
                    for desc in fmc_refs:
                        logger.warning(f"      the EXISTING FMC object '{original}' is used by: {desc}")
                else:
                    logger.warning(f"      the EXISTING FMC object '{original}' was not found "
                                    f"referenced by any NAT rule in the target NAT policy "
                                    f"(or this could not be checked -- see warnings above).")
        logger.warning("!" * 70)

    # 2. (existing objects/zones were pre-cached in step 1a, above)

    # 3. Perform FMC-Aware Value-Based Mapping (OFF by default).
    # When enabled, this reuses an existing FMC object/group that has the same value (IP/CIDR)
    # as a source ASA object but a DIFFERENT name, renaming every reference (groups, NAT rules,
    # ACLs) to that existing FMC name instead of creating a new object with the ASA's own name.
    # Default is now False: preserve the ASA's exact object/group names on the target FMC even
    # when a same-value object already exists there under a different name — a new object is
    # created to match the ASA naming exactly, and NAT/ACL rules reference that name. (An object
    # that already exists on FMC under the EXACT SAME name as the source ASA object is still
    # reused rather than duplicated — that's a separate, unavoidable check a few lines down,
    # since FMC enforces unique object names and would reject a second object with an identical
    # name regardless of this setting.)
    if dedupe_by_value:
        map_asa_objects_to_fmc_by_value(parsed_data, replicator)

    domain = replicator.domain_uuid
    
    # 4. Categorize new vs. existing objects and send new ones in bulk
    logger.info("\n--- Processing Network Objects ---")
    net_objects = translate_network_objects_to_fmc(parsed_data)
    new_hosts = []
    new_networks = []
    new_ranges = []
    new_fqdns = []

    for obj in net_objects:
        name = obj["name"]
        obj_type = obj["type"]
        if name in replicator.uuid_map:
            replicator.log_summary["Network Objects"].append({
                "status": "SKIPPED",
                "name": name,
                "type": obj_type,
                "uuid": replicator.uuid_map[name],
                "detail": "Object already exists on FMC"
            })
        else:
            if obj_type == "Host":
                new_hosts.append(obj)
            elif obj_type == "Network":
                new_networks.append(obj)
            elif obj_type == "Range":
                new_ranges.append(obj)
            elif obj_type == "FQDN":
                new_fqdns.append(obj)

    replicator.post_objects_bulk(f"/api/fmc_config/v1/domain/{domain}/object/hosts", new_hosts, "Network Objects")
    replicator.post_objects_bulk(f"/api/fmc_config/v1/domain/{domain}/object/networks", new_networks, "Network Objects")
    replicator.post_objects_bulk(f"/api/fmc_config/v1/domain/{domain}/object/ranges", new_ranges, "Network Objects")
    replicator.post_objects_bulk(f"/api/fmc_config/v1/domain/{domain}/object/fqdns", new_fqdns, "Network Objects")

    # 5. Categorize and push new Service Port Objects in bulk. Covers TCP/UDP ports, ICMP
    # types, and other IP protocols (esp/gre/eigrp/raw protocol numbers/...) -- see
    # translate_service_objects_to_fmc(). This includes both ASA-named `object service` objects
    # and the synthesized literal-derived objects added by expand_literal_service_group_members()
    # above, so they get real FMC UUIDs before service groups (step 7) try to reference them.
    logger.info("\n--- Processing Service Port Objects ---")
    svc_objects = translate_service_objects_to_fmc(parsed_data)
    new_tcp_ports = []
    new_udp_ports = []
    new_icmpv4_objs = []
    new_icmpv6_objs = []
    new_proto_objs = []

    for obj in svc_objects:
        name = obj["name"]
        obj_type = obj["type"]
        if name in replicator.uuid_map:
            replicator.log_summary["Service Objects"].append({
                "status": "SKIPPED",
                "name": name,
                "type": obj_type,
                "uuid": replicator.uuid_map[name],
                "detail": "Object already exists on FMC"
            })
        else:
            if obj_type == "TCPPortObject":
                new_tcp_ports.append(obj)
            elif obj_type == "UDPPortObject":
                new_udp_ports.append(obj)
            elif obj_type == "ICMPV4Object":
                new_icmpv4_objs.append(obj)
            elif obj_type == "ICMPV6Object":
                new_icmpv6_objs.append(obj)
            elif obj_type == "ProtocolPortObject":
                new_proto_objs.append(obj)

    replicator.post_objects_bulk(f"/api/fmc_config/v1/domain/{domain}/object/tcpportobjects", new_tcp_ports, "Service Objects")
    replicator.post_objects_bulk(f"/api/fmc_config/v1/domain/{domain}/object/udpportobjects", new_udp_ports, "Service Objects")
    replicator.post_objects_bulk(f"/api/fmc_config/v1/domain/{domain}/object/icmpv4objects", new_icmpv4_objs, "Service Objects")
    replicator.post_objects_bulk(f"/api/fmc_config/v1/domain/{domain}/object/icmpv6objects", new_icmpv6_objs, "Service Objects")
    replicator.post_objects_bulk(f"/api/fmc_config/v1/domain/{domain}/object/protocolportobjects", new_proto_objs, "Service Objects")

    # 6. Process and push Network Groups in bulk
    logger.info("\n--- Processing Network Groups ---")
    net_groups = translate_network_groups_to_fmc(parsed_data)
    new_net_groups = []
    for group in net_groups:
        name = group["name"]
        if name in replicator.uuid_map:
            replicator.log_summary["Network Groups"].append({
                "status": "SKIPPED",
                "name": name,
                "type": "NetworkGroup",
                "uuid": replicator.uuid_map[name],
                "detail": "Object already exists on FMC"
            })
        else:
            new_net_groups.append(group)

    # FMC requires group members to be referenced by id, not name -- see
    # _resolve_group_object_ids(). Posted in dependency order (_post_groups_in_dependency_order)
    # so a group nesting another brand-new network group gets that nested group's real UUID
    # instead of losing the reference.
    _post_groups_in_dependency_order(
        replicator, new_net_groups,
        f"/api/fmc_config/v1/domain/{domain}/object/networkgroups",
        "Network Groups", "NetworkGroup")

    # 7. Process and push Service Groups in bulk
    logger.info("\n--- Processing Service Groups ---")
    svc_groups = translate_service_groups_to_fmc(parsed_data)
    new_svc_groups = []
    for group in svc_groups:
        name = group["name"]
        if name in replicator.uuid_map:
            replicator.log_summary["Service Groups"].append({
                "status": "SKIPPED",
                "name": name,
                "type": "PortObjectGroup",
                "uuid": replicator.uuid_map[name],
                "detail": "Object already exists on FMC"
            })
        else:
            new_svc_groups.append(group)

    # Same id-resolution requirement and dependency-ordering as network groups above.
    _post_groups_in_dependency_order(
        replicator, new_svc_groups,
        f"/api/fmc_config/v1/domain/{domain}/object/portobjectgroups",
        "Service Groups", "PortObjectGroup")

    # 8. Migrate NAT rules: Twice/Manual NAT (Section 1/3) AND Object/Auto NAT (Section 2), with
    # policy locking. Both share the same zone-resolution logic and the same NAT policy lock.
    if target_nat_policy_uuid and (parsed_data.get("twice_nat") or parsed_data.get("object_nat")):

        # Zone resolution: ASA interface names (e.g. "INSIDE") almost never match the FMC
        # security zone naming convention (e.g. "FTD_INSIDE") — the --zone-map JSON file is how
        # the caller tells us that mapping. Both lookup stages (ASA nameif -> FMC zone *name* via
        # --zone-map, then FMC zone name -> UUID via what's actually configured on the FMC) were
        # previously exact-match, case-sensitive dict lookups with NO warning on failure: if a
        # case mismatch or missing entry meant a zone couldn't be resolved, the NAT rule was
        # still created, just silently missing its sourceInterface/destinationInterface — i.e. a
        # rule the ASA scoped to a specific interface pair would land on FMC scoped to ANY zone.
        # Fixed to match case-insensitively and to warn loudly whenever a zone can't be resolved,
        # so this is never silent. Shared by both the Twice NAT and Object NAT sections below.
        _zone_map_ci = {k.lower(): v for k, v in (parsed_zone_map or {}).items()}
        _fmc_zone_map_ci = {k.lower(): v for k, v in replicator.zone_map.items()}
        _warned_zones = set()

        def _resolve_zone_uuid(intf):
            if not intf or intf.lower() == "any":
                return None
            if not parsed_zone_map:
                if intf not in _warned_zones:
                    logger.warning(f"  [ZONE] No --zone-map supplied — NAT rules referencing "
                                    f"interface '{intf}' will be created with NO zone restriction "
                                    f"(applies to any zone) instead of being scoped like the "
                                    f"source ASA rule.")
                    _warned_zones.add(intf)
                return None
            fmc_zone_name = _zone_map_ci.get(intf.lower())
            if not fmc_zone_name:
                if intf not in _warned_zones:
                    logger.warning(f"  [ZONE] Interface '{intf}' has no entry in --zone-map — "
                                    f"affected NAT rules will have NO zone restriction.")
                    _warned_zones.add(intf)
                return None
            zone_uuid = _fmc_zone_map_ci.get(fmc_zone_name.lower())
            if not zone_uuid:
                if fmc_zone_name not in _warned_zones:
                    logger.warning(f"  [ZONE] --zone-map maps '{intf}' -> '{fmc_zone_name}', but "
                                    f"no security zone named '{fmc_zone_name}' was found on the "
                                    f"target FMC — affected NAT rules will have NO zone restriction. "
                                    f"Check for a typo/case mismatch against the FMC's actual zone name.")
                    _warned_zones.add(fmc_zone_name)
                return None
            return zone_uuid

        # Acquire NAT policy lock to prevent concurrent GUI edits (covers both NAT rule types)
        nat_locked = replicator.lock_policy(target_nat_policy_uuid, "FTDNatPolicy")
        if not nat_locked and not replicator.dry_run:
            logger.warning("Could not acquire NAT policy lock. Proceeding without lock — "
                            "concurrent edits may cause conflicts.")

        try:
            # --- 8a. Twice / Manual NAT (Section 1 / Section 3) ---
            if parsed_data.get("twice_nat"):
                logger.info("\n--- Processing Twice/Manual NAT Rules ---")
                nat_rules_before = []
                nat_rules_after = []

                for index, nat in enumerate(parsed_data["twice_nat"]):
                    src_zone_uuid = _resolve_zone_uuid(nat.get("src_interface"))
                    dst_zone_uuid = _resolve_zone_uuid(nat.get("dst_interface"))

                    nat_payload = {
                        "type": "FTDManualNatRule",
                        "natType": "DYNAMIC" if nat.get("nat_type") == "dynamic" else "STATIC",
                        # natType/enabled were previously hardcoded to "STATIC"/True for every
                        # rule regardless of the source ASA rule — see git history for the
                        # incident this fixed (every dynamic/PAT Twice NAT rule silently became a
                        # FMC STATIC rule, and "inactive" rules were silently re-enabled).
                        "enabled": not nat.get("inactive", False),
                    }
                    skip_reason = None

                    # Source side: real (skip entirely for "any" -> omit originalSource)
                    real_src = nat.get("real_src")
                    if real_src and real_src.lower() != "any":
                        real_src_uuid = replicator.uuid_map.get(real_src)
                        if not real_src_uuid:
                            skip_reason = f"real source '{real_src}' has no FMC UUID"
                        else:
                            nat_payload["originalSource"] = {
                                "id": real_src_uuid,
                                "type": _resolve_fmc_object_type(parsed_data, real_src)
                            }

                    # Source side: mapped (object / interface / pat-pool). mapped_src_kind is
                    # always set by the current parser; defaulted here to "object" when a caller
                    # supplies mapped_src without an explicit kind (e.g. hand-built dicts in
                    # tests, or older callers) so behavior degrades to the pre-rewrite default
                    # rather than silently omitting translatedSource.
                    if not skip_reason:
                        src_kind = nat.get("mapped_src_kind") or ("object" if nat.get("mapped_src") else None)
                        if src_kind == "interface":
                            nat_payload["interfaceInTranslatedSource"] = True
                            if nat.get("src_interface_ipv6"):
                                nat_payload["interfaceIpv6"] = True
                        elif src_kind == "pat-pool":
                            pat_opts = _build_pat_options(parsed_data, replicator, nat.get("mapped_src"),
                                                           nat.get("src_pat_pool_options"))
                            if not pat_opts:
                                skip_reason = f"PAT pool '{nat.get('mapped_src')}' has no FMC UUID"
                            else:
                                nat_payload["patOptions"] = pat_opts
                                nat_payload["natType"] = "DYNAMIC"
                        elif src_kind == "object":
                            mapped_src_uuid = replicator.uuid_map.get(nat.get("mapped_src"))
                            if not mapped_src_uuid:
                                skip_reason = f"mapped source '{nat.get('mapped_src')}' has no FMC UUID"
                            else:
                                nat_payload["translatedSource"] = {
                                    "id": mapped_src_uuid,
                                    "type": _resolve_fmc_object_type(parsed_data, nat.get("mapped_src"))
                                }
                        if src_kind and nat.get("src_interface_pat_fallback"):
                            nat_payload["fallThrough"] = True

                    # Destination side (optional -- a source-only rule has no destination clause
                    # at all; previously this was NOT supported and every such rule was silently
                    # skipped because the code unconditionally required a destination match). A
                    # destination clause is present whenever real_dst is set; mapped_dst_kind is
                    # defaulted to "object" the same way as mapped_src_kind above for backward
                    # compatibility with hand-built/older nat dicts that lack the kind field.
                    dst_kind = nat.get("mapped_dst_kind") or ("object" if nat.get("mapped_dst") else None)
                    if not skip_reason and nat.get("real_dst"):
                        real_dst = nat.get("real_dst")
                        real_dst_uuid = replicator.uuid_map.get(real_dst) if real_dst else None
                        if not real_dst_uuid:
                            skip_reason = f"destination real object '{real_dst}' has no FMC UUID"
                        else:
                            nat_payload["originalDestination"] = {
                                "id": real_dst_uuid,
                                "type": _resolve_fmc_object_type(parsed_data, real_dst)
                            }
                            if dst_kind == "interface":
                                nat_payload["interfaceInOriginalDestination"] = True
                                if nat.get("dst_interface_ipv6"):
                                    nat_payload["interfaceIpv6"] = True
                            else:
                                mapped_dst_uuid = replicator.uuid_map.get(nat.get("mapped_dst"))
                                if not mapped_dst_uuid:
                                    skip_reason = f"mapped destination '{nat.get('mapped_dst')}' has no FMC UUID"
                                else:
                                    nat_payload["translatedDestination"] = {
                                        "id": mapped_dst_uuid,
                                        "type": _resolve_fmc_object_type(parsed_data, nat.get("mapped_dst"))
                                    }
                    elif not skip_reason and nat.get("dns"):
                        # dns is only valid for a source-only rule (no destination) per the ASA
                        # command reference.
                        nat_payload["dns"] = True

                    # Service (port translation) — references named service objects, resolved to
                    # source-port vs destination-port translation via _resolve_nat_service_pair.
                    if not skip_reason and nat.get("service_token_1") and nat.get("service_token_2"):
                        resolved = _resolve_nat_service_pair(
                            parsed_data, nat["service_token_1"], nat["service_token_2"],
                            is_dynamic=(nat.get("nat_type") == "dynamic"))
                        if not resolved:
                            skip_reason = (f"service objects '{nat['service_token_1']}'/"
                                            f"'{nat['service_token_2']}' could not be resolved")
                        else:
                            is_src_xlate, real_tok, mapped_tok = resolved
                            real_svc_uuid = replicator.uuid_map.get(real_tok)
                            mapped_svc_uuid = replicator.uuid_map.get(mapped_tok)
                            if not (real_svc_uuid and mapped_svc_uuid):
                                skip_reason = (f"service objects '{real_tok}'/'{mapped_tok}' have "
                                               f"no FMC UUID")
                            else:
                                real_ref = {"id": real_svc_uuid, "type": _resolve_fmc_service_type(parsed_data, real_tok)}
                                mapped_ref = {"id": mapped_svc_uuid, "type": _resolve_fmc_service_type(parsed_data, mapped_tok)}
                                if is_src_xlate:
                                    nat_payload["originalSourcePort"] = real_ref
                                    nat_payload["translatedSourcePort"] = mapped_ref
                                else:
                                    nat_payload["originalDestinationPort"] = mapped_ref
                                    nat_payload["translatedDestinationPort"] = real_ref

                    if skip_reason:
                        logger.warning(f"  [TWICE NAT] Skipping rule {index+1}: {skip_reason}. "
                                        f"Raw: {nat.get('raw')}")
                        continue

                    if nat.get("net_to_net"):
                        nat_payload["netToNet"] = True
                    if nat.get("unidirectional"):
                        nat_payload["unidirectional"] = True
                    if nat.get("no_proxy_arp"):
                        nat_payload["noProxyArp"] = True
                    if nat.get("route_lookup"):
                        nat_payload["routeLookup"] = True
                    if src_zone_uuid:
                        nat_payload["sourceInterface"] = {"id": src_zone_uuid, "type": "SecurityZone"}
                    if dst_zone_uuid:
                        nat_payload["destinationInterface"] = {"id": dst_zone_uuid, "type": "SecurityZone"}

                    if nat.get("section") == "after-auto":
                        nat_rules_after.append(nat_payload)
                    else:
                        nat_rules_before.append(nat_payload)

                nat_path = f"/api/fmc_config/v1/domain/{domain}/policy/ftdnatpolicies/{target_nat_policy_uuid}/manualnatrules"
                replicator.post_objects_bulk(nat_path, nat_rules_before, "NAT Rules",
                                              lock_policy_uuid=target_nat_policy_uuid,
                                              lock_policy_type="FTDNatPolicy")
                if nat_rules_after:
                    # Section 3 ("after-auto" in ASA) — placed after the Auto NAT rules. Per the
                    # fmcapi reference implementation, this is selected via a `section` query
                    # parameter on the manualnatrules endpoint rather than a JSON body field, so
                    # it needs its own bulk POST call with its own URL.
                    logger.info(f"  [NAT Rules] Posting {len(nat_rules_after)} Section-3 "
                                f"(after-auto) rule(s) separately...")
                    replicator.post_objects_bulk(f"{nat_path}?section=after_auto", nat_rules_after, "NAT Rules",
                                                  lock_policy_uuid=target_nat_policy_uuid,
                                                  lock_policy_type="FTDNatPolicy")

            # --- 8b. Object / Auto NAT (Section 2) ---
            if parsed_data.get("object_nat"):
                logger.info("\n--- Processing Object NAT (Auto-NAT) Rules ---")
                auto_nat_payload = []

                for index, nat in enumerate(parsed_data["object_nat"]):
                    if nat.get("inactive"):
                        # FMC's AutoNatRules schema has no enable/disable flag (unlike
                        # ManualNatRules' "enabled") -- existence of the rule IS the enabled
                        # state, tied directly to the object. Rather than create an always-active
                        # rule that misrepresents a deliberately-disabled ASA rule, skip it and
                        # say so explicitly.
                        logger.warning(f"  [OBJECT NAT] Skipping inactive rule for "
                                        f"'{nat.get('object_name')}': FMC Auto NAT rules have no "
                                        f"inactive/disabled state to mirror this. Raw: {nat.get('raw')}")
                        continue

                    real_name = nat.get("object_name")
                    real_uuid = replicator.uuid_map.get(real_name)
                    if not real_uuid:
                        logger.warning(f"  [OBJECT NAT] Skipping rule for '{real_name}': object "
                                        f"was not created on FMC. Raw: {nat.get('raw')}")
                        continue

                    payload = {
                        "type": "FTDAutoNatRule",
                        "natType": "STATIC" if nat.get("nat_type") == "static" else "DYNAMIC",
                        "originalNetwork": {"id": real_uuid, "type": _resolve_fmc_object_type(parsed_data, real_name)},
                        "dns": bool(nat.get("dns")),
                        "routeLookup": bool(nat.get("route_lookup")),
                        "noProxyArp": bool(nat.get("no_proxy_arp")),
                        "netToNet": bool(nat.get("net_to_net")),
                    }

                    kind = nat.get("mapped_kind")
                    skip_reason = None
                    if kind == "interface":
                        payload["interfaceInTranslatedNetwork"] = True
                        if nat.get("interface_ipv6"):
                            payload["interfaceIpv6"] = True
                    elif kind == "pat-pool":
                        pat_opts = _build_pat_options(parsed_data, replicator, nat.get("mapped_address"),
                                                       nat.get("pat_pool_options"))
                        if not pat_opts:
                            skip_reason = f"PAT pool '{nat.get('mapped_address')}' has no FMC UUID"
                        else:
                            payload["patOptions"] = pat_opts
                            payload["natType"] = "DYNAMIC"
                    else:
                        mapped_uuid = replicator.uuid_map.get(nat.get("mapped_address"))
                        if not mapped_uuid:
                            skip_reason = f"mapped object '{nat.get('mapped_address')}' has no FMC UUID"
                        else:
                            payload["translatedNetwork"] = {
                                "id": mapped_uuid,
                                "type": _resolve_fmc_object_type(parsed_data, nat.get("mapped_address"))
                            }

                    if skip_reason:
                        logger.warning(f"  [OBJECT NAT] Skipping rule for '{real_name}': {skip_reason}. "
                                        f"Raw: {nat.get('raw')}")
                        continue

                    if nat.get("interface_pat_fallback"):
                        payload["fallThrough"] = True

                    if nat.get("service_protocol") and nat.get("real_port") and nat.get("mapped_port"):
                        payload["serviceProtocol"] = nat["service_protocol"].upper()
                        payload["originalPort"] = nat["real_port"]
                        payload["translatedPort"] = nat["mapped_port"]

                    src_zone_uuid = _resolve_zone_uuid(nat.get("src_interface"))
                    dst_zone_uuid = _resolve_zone_uuid(nat.get("dst_interface"))
                    if src_zone_uuid:
                        payload["sourceInterface"] = {"id": src_zone_uuid, "type": "SecurityZone"}
                    if dst_zone_uuid:
                        payload["destinationInterface"] = {"id": dst_zone_uuid, "type": "SecurityZone"}

                    auto_nat_payload.append(payload)

                auto_nat_path = f"/api/fmc_config/v1/domain/{domain}/policy/ftdnatpolicies/{target_nat_policy_uuid}/autonatrules"
                replicator.post_objects_bulk(auto_nat_path, auto_nat_payload, "Object NAT Rules",
                                              lock_policy_uuid=target_nat_policy_uuid,
                                              lock_policy_type="FTDNatPolicy")
        finally:
            # Always release the lock, even on failure
            if nat_locked:
                replicator.unlock_policy(target_nat_policy_uuid, "FTDNatPolicy")

    # 9. Lock and write ACP rules (when target ACP is provided)
    if target_acp_uuid:
        acp_locked = replicator.lock_policy(target_acp_uuid, "AccessPolicy")
        if not acp_locked and not replicator.dry_run:
            logger.warning("Could not acquire ACP lock. Proceeding without lock — "
                            "concurrent edits may cause conflicts.")
        try:
            # ACP rule creation will be implemented here in a future iteration.
            # The locking infrastructure is in place and ready.
            logger.info(f"ACP policy {target_acp_uuid} locked for rule migration (placeholder).")
        finally:
            if acp_locked:
                replicator.unlock_policy(target_acp_uuid, "AccessPolicy")

    logger.info("\nReplication push sequence completed.")
    
    # Generate and save report
    timestamp = datetime.now().strftime("%Y-%m-%d_%H%M")
    report_path = f"output/migration_report_{timestamp}.txt"
    
    try:
        os.makedirs("output", exist_ok=True)
        with open(report_path, "w", encoding="utf-8") as f:
            f.write("======================================================================\n")
            f.write("Cisco FMC Migration Audit Report\n")
            f.write(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Target FMC Host: {replicator.host}\n")
            f.write(f"Target FMC Version: {replicator.fmc_version}\n")
            if replicator.plan_mode:
                f.write("Execution Mode: PLAN (read-only preview against the LIVE FMC -- nothing written)\n")
            elif replicator.dry_run:
                f.write("Execution Mode: DRY-RUN (fully simulated, no live FMC contacted)\n")
            else:
                f.write("Execution Mode: LIVE DEPLOYMENT\n")
            f.write("======================================================================\n\n")

            if name_collisions:
                f.write("======================================================================\n")
                f.write("NAME COLLISION NOTICE -- objects renamed to avoid overwriting/corrupting\n")
                f.write("an existing FMC object or another migrated object. Two distinct reasons:\n")
                f.write("  (sanitize_collision) the ASA name needed character/length sanitizing,\n")
                f.write("    and the sanitized result collided with an existing or another name.\n")
                f.write("  (value_mismatch) the ASA name needed NO sanitizing and matches an\n")
                f.write("    EXISTING FMC object's name EXACTLY, but that FMC object's actual\n")
                f.write("    value/membership is DIFFERENT from the ASA source -- reusing it by\n")
                f.write("    name would have silently applied the wrong value everywhere this\n")
                f.write("    name is referenced. See sanitize_parsed_names() and\n")
                f.write("    detect_same_name_value_mismatches() for full detail.\n")
                f.write("Nothing was skipped or overwritten -- each object below was still\n")
                f.write("migrated, under the NEW name shown. Please verify the NAT rule(s) listed\n")
                f.write("for each (both the ASA source and, for value_mismatch entries, what's\n")
                f.write("already configured on the FMC) are still correct.\n")
                f.write("======================================================================\n")
                for original, new_name, section, reason in name_collisions:
                    f.write(f"\n'{original}' ({section}) -> renamed to '{new_name}'  [{reason}]\n")
                    refs = name_collision_nat_refs.get(original, [])
                    if refs:
                        f.write("  Referenced by this ASA NAT configuration:\n")
                        for raw in refs:
                            f.write(f"    {raw}\n")
                    else:
                        f.write("  (Not referenced by any NAT rule in the source ASA config.)\n")
                    if reason == "value_mismatch":
                        fmc_refs = name_collision_fmc_refs.get(original, [])
                        if fmc_refs:
                            f.write(f"  The EXISTING FMC object still named '{original}' is used by:\n")
                            for desc in fmc_refs:
                                f.write(f"    {desc}\n")
                        else:
                            f.write(f"  The EXISTING FMC object still named '{original}' was not "
                                     f"found referenced by any NAT rule in the target NAT policy\n"
                                     f"    (or this could not be checked -- see the console/log "
                                     f"output for this run).\n")
                f.write("\n======================================================================\n\n")

            # --- Highlighted recap: REUSED (untouched) vs NEWLY CREATED (DTA_-tagged) ----------
            # Written BEFORE the full per-category detail listing so it's the first thing a human
            # reviewer sees: exactly which objects/groups already exist on the FMC and will be
            # left completely alone, versus exactly what this run will actually write.
            all_items = [(cat, item) for cat, items in replicator.log_summary.items() for item in items]
            reused_items = [(cat, item) for cat, item in all_items if item["status"] == "SKIPPED"]
            created_items = [(cat, item) for cat, item in all_items if item["status"] == "CREATED"]

            f.write("======================================================================\n")
            f.write(f"ALREADY ON FMC -- WILL BE REUSED, LEFT COMPLETELY UNCHANGED ({len(reused_items)})\n")
            f.write("======================================================================\n")
            if reused_items:
                for cat, item in reused_items:
                    f.write(f"  [{cat}] '{item.get('name')}' (Type: {item.get('type') or 'Unknown'}, "
                             f"existing UUID: {item.get('uuid')}) -- matched by name on the live FMC; "
                             f"NOT renamed, NOT re-described, NOT modified in any way.\n")
            else:
                f.write("  (None -- every object/group/NAT rule below is newly created.)\n")
            f.write("\n")

            f.write("======================================================================\n")
            f.write(f"NEWLY CREATED THIS RUN -- '{DTA_NAME_PREFIX}' prefix, description "
                     f"'{DTA_DESCRIPTION}' ({len(created_items)})\n")
            f.write("======================================================================\n")
            if created_items:
                for cat, item in created_items:
                    fmc_name = item.get("fmc_name")
                    if fmc_name and fmc_name != item.get("name"):
                        f.write(f"  [{cat}] ASA name '{item.get('name')}' -> created on FMC as "
                                 f"'{fmc_name}' (Type: {item.get('type') or 'Unknown'}, UUID: {item.get('uuid')})\n")
                    else:
                        # NAT rules (and any other unnamed payload type) have no "name" field to
                        # prefix -- only the DTA_DESCRIPTION description tags them.
                        f.write(f"  [{cat}] '{item.get('name')}' (Type: {item.get('type') or 'Unknown'}, "
                                 f"UUID: {item.get('uuid')}) -- description set to '{DTA_DESCRIPTION}'\n")
            else:
                f.write("  (None -- nothing new needs to be created; everything already exists on the FMC.)\n")
            f.write(f"\nEvery batch above was capped at {MAX_BATCH_SIZE} item(s) per API call")
            if replicator.confirm_batches:
                f.write(", pausing for an explicit operator go-ahead between batches.\n")
            else:
                f.write(".\n")
            f.write("\n")

            # --- PLAN MODE ONLY: the exact, frozen, ready-to-push batches migrate_apply.py will
            # replay -- this is the "complete, ready-to-push configuration ... for manual review"
            # requirement. Each batch is shown here with its item-by-item preview and the exact
            # filename its full JSON payload will be written to during apply, BEFORE that batch is
            # ever sent -- so a reviewer can see the whole shape of the live push up front, not
            # just discover it batch-by-batch during Step 3.
            if replicator.plan_mode and replicator.planned_batches:
                f.write("======================================================================\n")
                f.write(f"READY-TO-PUSH BATCHES ({len(replicator.planned_batches)}) -- ")
                f.write("this is EXACTLY what migrate_apply.py will send, in this exact order\n")
                f.write("======================================================================\n")
                f.write("Each batch below is shown to you again, individually, for a final\n")
                f.write("approval BEFORE it is sent, when you run migrate_apply.py -- nothing here\n")
                f.write("is sent automatically. The full JSON request body for each batch will be\n")
                f.write("written to the filename shown, in the output/ folder, at that time.\n\n")
                for batch in replicator.planned_batches:
                    idx = batch.get("batch_index", 0)
                    preview_filename = FMCReplicator._batch_json_filename(batch)
                    f.write(f"Batch {idx + 1}: '{batch.get('category')}' "
                             f"({len(batch.get('wire_batch', []))} item(s))\n")
                    f.write(f"  Full JSON payload will be written to: output/{preview_filename}\n")
                    for line in batch.get("preview") or []:
                        f.write(f"    {line}\n")
                    if batch.get("lock_policy_uuid"):
                        f.write(f"  (requires a brief {batch.get('lock_policy_type')} policy lock "
                                 f"while this batch is sent)\n")
                    f.write("\n")
                f.write("======================================================================\n\n")

            # --- NAT rules: per-rule status of every object/group they reference ---------------
            # A NAT rule itself has no FMC "name" field and is never matched/reused by this tool
            # -- every NAT rule below was newly created -- but the objects/groups IT REFERENCES
            # may be either newly created (DTA_-tagged) in this same run or pre-existing objects
            # being reused as-is. This section makes that explicit per rule.
            def _reference_status_label(name):
                if not name or str(name).lower() == "any":
                    return None
                fmc_name = replicator.newly_created_names.get(name)
                if fmc_name:
                    return f"'{name}' -> NEW, created as '{fmc_name}' (description: {DTA_DESCRIPTION})"
                if name in replicator.uuid_map:
                    return f"'{name}' -> EXISTING on FMC, REUSED as-is (UUID: {replicator.uuid_map[name]}, untouched)"
                return f"'{name}' -> NOT RESOLVED (no FMC object -- see FAILED/warning entries above)"

            nat_rules_present = parsed_data.get("twice_nat") or parsed_data.get("object_nat")
            if nat_rules_present:
                f.write("======================================================================\n")
                f.write("NAT RULES -- REFERENCED OBJECT STATUS (new vs. existing/reused)\n")
                f.write("======================================================================\n")
                for nat in parsed_data.get("twice_nat", []):
                    f.write(f"\nASA rule: {nat.get('raw', '')}\n")
                    for field in ("real_src", "mapped_src", "real_dst", "mapped_dst"):
                        label = _reference_status_label(nat.get(field))
                        if label:
                            f.write(f"    {field}: {label}\n")
                for nat in parsed_data.get("object_nat", []):
                    f.write(f"\nASA rule: {nat.get('raw', '')}\n")
                    label = _reference_status_label(nat.get("object_name"))
                    if label:
                        f.write(f"    object_name: {label}\n")
                    if nat.get("mapped_kind") in ("object", "pat-pool"):
                        label = _reference_status_label(nat.get("mapped_address"))
                        if label:
                            f.write(f"    mapped_address: {label}\n")
                f.write("\n")

            total_eval = 0
            total_created = 0
            total_skipped = 0
            total_failed = 0
            total_not_attempted = 0

            for cat, items in replicator.log_summary.items():
                f.write(f"--- {cat} ---\n")
                if not items:
                    f.write("No items migrated in this category.\n\n")
                    continue
                for item in items:
                    status = item["status"]
                    name = item.get("name") or "UnnamedRule"
                    fmc_name = item.get("fmc_name")
                    obj_type = item.get("type") or "Unknown"
                    uuid = item.get("uuid")
                    detail = item.get("detail") or ""

                    total_eval += 1
                    if status == "CREATED":
                        total_created += 1
                        label = f"{name} -> {fmc_name}" if fmc_name and fmc_name != name else str(name)
                        f.write(f"[CREATED] {label:<40} (Type: {str(obj_type):<10}, UUID: {uuid})\n")
                    elif status == "SKIPPED":
                        total_skipped += 1
                        f.write(f"[SKIPPED] {str(name):<40} (Type: {str(obj_type):<10}, Reason: Already exists on FMC -- REUSED, UUID: {uuid})\n")
                    elif status == "FAILED":
                        total_failed += 1
                        f.write(f"[FAILED]  {str(name):<40} (Type: {str(obj_type):<10}, Reason: {detail})\n")
                    elif status == "NOT_ATTEMPTED":
                        total_not_attempted += 1
                        f.write(f"[NOT SENT] {str(name):<39} (Type: {str(obj_type):<10}, Reason: {detail})\n")
                f.write("\n")

            f.write("======================================================================\n")
            f.write("Migration Summary\n")
            f.write(f"Total Items Evaluated: {total_eval}\n")
            f.write(f"- Created (newly, DTA_-tagged): {total_created}\n")
            f.write(f"- Skipped (Pre-existing, reused unchanged): {total_skipped}\n")
            f.write(f"- Failed: {total_failed}\n")
            if total_not_attempted:
                f.write(f"- Not sent (operator stopped an earlier batch): {total_not_attempted}\n")
            f.write(f"Batch size cap: {MAX_BATCH_SIZE} item(s) per API call"
                     f"{' (paused for approval between batches)' if replicator.confirm_batches else ''}\n")
            f.write("======================================================================\n")

        logger.info(f"Migration Audit Report successfully written to {report_path}")
    except Exception as e:
        logger.error(f"Error writing audit report: {e}")
        report_path = None

    return {
        "rename_map": rename_map,
        "name_collisions": name_collisions,
        "name_collision_nat_refs": name_collision_nat_refs,
        "name_collision_fmc_refs": name_collision_fmc_refs,
        "report_path": report_path,
        # Only populated on a plan_mode run -- see FMCReplicator.planned_batches. This is the
        # frozen, ready-to-push configuration migrate_plan.py persists into the plan JSON and
        # migrate_apply.py's apply_push_batches() replays batch-by-batch at apply time.
        "push_batches": replicator.planned_batches,
    }


def main():
    parser = argparse.ArgumentParser(description="Replicate Cisco ASA/FTD configuration elements locally with enterprise features.")
    parser.add_argument("--source", required=True, help="Path to raw Cisco configuration text backup.")
    parser.add_argument("--target-platform", choices=["asa", "fmc", "terraform", "ansible"], default="asa", help="Target platform (default: asa).")
    parser.add_argument("--output", default=None, help="Path to write the generated output file.")
    
    # Enterprise Options
    parser.add_argument("--dry-run", action="store_true", help="Simulate all API calls without making changes.")
    parser.add_argument("--rollback-on-fail", action="store_true", help="Attempt to rollback created objects if any step fails.")
    parser.add_argument("--deploy", action="store_true", help="Trigger FMC deployment after successful migration.")
    parser.add_argument("--zone-map", default=None,
                         help="JSON file mapping ASA interface names to FMC security zones. Also "
                              "used by --target-platform terraform to scope generated NAT rules "
                              "to a zone (via a fmc_security_zones data source, resolved by name "
                              "at 'terraform apply' time); omitted entirely means no zone "
                              "restriction, same as the live push.")
    parser.add_argument("--nat-policy-uuid", default=None,
                         help="UUID of target FMC NAT policy for NAT rule migration. For "
                              "--target-platform terraform, this is optional: if given, it's baked "
                              "into the generated .tf as a literal; if omitted, the .tf declares a "
                              "nat_policy_id variable for you to fill in instead.")
    parser.add_argument("--acp-uuid", default=None, help="UUID of target FMC Access Control Policy for ACP rule migration.")
    parser.add_argument("--dedupe-by-value", action="store_true",
                         help="If an object/group with the same value (IP/CIDR) already exists on the "
                              "FMC under a DIFFERENT name, reuse it and rewrite NAT/ACL references to "
                              "that existing name instead of creating a new object. OFF by default: "
                              "the ASA's exact object/group names are always preserved on the target "
                              "FMC, and NAT rules reference those exact names, even if a same-value "
                              "object already exists there under another name.")

    # FMC Push Options
    parser.add_argument("--push", action="store_true", help="Push parsed objects to a live FMC instance.")
    parser.add_argument("--fmc-host", default=None, help="FMC hostname or IP address.")
    parser.add_argument("--fmc-user", default=None, help="FMC API username.")
    parser.add_argument("--fmc-pass", default=None,
                         help="FMC API password. INSECURE: visible in process listings (ps/history). "
                              "Omit this flag to be prompted securely via getpass instead.")
    parser.add_argument("--fmc-port", type=int, default=443, help="FMC API port (default: 443).")
    parser.add_argument("--ca-bundle", default=None,
                         help="Path to a CA certificate bundle to validate the FMC's TLS certificate.")
    parser.add_argument("--insecure", action="store_true",
                         help="Disable TLS certificate verification entirely. Only use against "
                              "lab FMCs with self-signed certificates.")
    parser.add_argument("--batch-size", type=int, default=MAX_BATCH_SIZE,
                         help=f"Max objects/object-groups/NAT rules sent to the FMC per bulk-create "
                              f"API call on a live (non-dry-run) push. Hard company policy cap of "
                              f"{MAX_BATCH_SIZE} -- values above this are rejected. On a live push, "
                              f"the run pauses for an explicit go-ahead after every batch. "
                              f"(default: {MAX_BATCH_SIZE})")

    args = parser.parse_args()

    if args.push and not (1 <= args.batch_size <= MAX_BATCH_SIZE):
        logger.error(f"--batch-size must be between 1 and {MAX_BATCH_SIZE} (company policy hard cap).")
        sys.exit(1)

    # Parse source configuration
    # NOTE: this previously called CiscoConfigParser() with no arguments then parser_obj.parse(args.source) —
    # CiscoConfigParser.__init__() requires the raw config text, and parse() takes no arguments (see
    # parse_cisco_config.py). That meant this CLI's entry point raised a TypeError on every single
    # invocation, before ever reaching a source file. Fixed to read the file first, then construct/parse.
    try:
        with open(args.source, "r", encoding="utf-8", errors="replace") as f:
            source_text = f.read()
    except OSError as e:
        logger.error(f"Could not read source configuration file '{args.source}': {e}")
        sys.exit(1)

    parser_obj = CiscoConfigParser(source_text)
    parsed_data = parser_obj.parse()

    if not parsed_data:
        logger.error("Failed to parse configuration file.")
        sys.exit(1)

    # Zone map handling
    parsed_zone_map = None
    if args.zone_map:
        try:
            import json
            with open(args.zone_map, "r") as zf:
                parsed_zone_map = json.load(zf)
            logger.info(f"Loaded zone map from {args.zone_map}")
        except Exception as e:
            logger.error(f"Error loading zone map: {e}")
            sys.exit(1)

    target_platform = args.target_platform

    # Generate platform-specific output
    # NOTE: this branch previously called generate_asa_replication_cli() (raw ASA CLI text) for
    # every target, including "terraform" and "ansible" — mislabeled "Placeholder" even though
    # translate_to_terraform()/translate_to_ansible() were fully implemented elsewhere in this
    # file and simply never wired in here. Anyone running --target-platform terraform got plain
    # ASA CLI commands written into a .tf file. Fixed to call the matching translator.
    if target_platform in ("terraform", "ansible"):
        # Same literal-expansion steps push_to_fmc() always runs before translating NAT/service
        # groups -- without these, an inline literal service-group member or an inline-IP NAT
        # address (e.g. `nat (inside,outside) static 10.2.2.2 dns`) has no named object to
        # reference and would be silently skipped by the offline generators below, exactly like
        # the bug expand_literal_service_group_members()/expand_literal_nat_addresses() were
        # written to fix on the live path. Safe here: parsed_data is local to this one run.
        expand_literal_service_group_members(parsed_data)
        expand_literal_nat_addresses(parsed_data)

    if target_platform == "asa":
        output = generate_asa_replication_cli(parsed_data)
    elif target_platform == "fmc":
        output = generate_asa_replication_cli(parsed_data)  # FMC target uses the live --push path (push_to_fmc); this text output is a human-readable preview only.
    elif target_platform == "terraform":
        output = translate_to_terraform(parsed_data, zone_map=parsed_zone_map, nat_policy_uuid=args.nat_policy_uuid)
    elif target_platform == "ansible":
        output = translate_to_ansible(parsed_data)
    else:
        output = generate_asa_replication_cli(parsed_data)

    # Write output file
    if args.output:
        try:
            os.makedirs(os.path.dirname(args.output) if os.path.dirname(args.output) else ".", exist_ok=True)
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(output)
            logger.info(f"Output written to {args.output}")
        except Exception as e:
            logger.error(f"Error writing output: {e}")
    else:
        print(output)

    # FMC Push
    if args.push:
        if not all([args.fmc_host, args.fmc_user]):
            logger.error("--fmc-host and --fmc-user are required with --push.")
            sys.exit(1)

        fmc_pass = args.fmc_pass
        if not fmc_pass:
            fmc_pass = getpass.getpass(f"FMC password for {args.fmc_user}@{args.fmc_host}: ")
        else:
            logger.warning("--fmc-pass was supplied on the command line and may be visible to other "
                            "local users via 'ps' or shell history. Prefer omitting it and using the "
                            "secure prompt.")

        if args.insecure:
            verify = False
        elif args.ca_bundle:
            verify = args.ca_bundle
        else:
            verify = True

        replicator = FMCReplicator(
            host=args.fmc_host,
            username=args.fmc_user,
            password=fmc_pass,
            port=args.fmc_port,
            dry_run=args.dry_run,
            verify=verify,
            batch_size=args.batch_size,
            # Only a genuinely live push (--push without --dry-run) needs per-batch approval --
            # a dry-run is already fully simulated and writes nothing.
            confirm_batches=(not args.dry_run),
        )

        push_to_fmc(
            parsed_data,
            replicator,
            parsed_zone_map=parsed_zone_map,
            target_nat_policy_uuid=getattr(args, 'nat_policy_uuid', None),
            target_acp_uuid=getattr(args, 'acp_uuid', None),
            dedupe_by_value=getattr(args, 'dedupe_by_value', False)
        )

        # Optional deployment
        if args.deploy and not args.dry_run:
            logger.info("Triggering FMC deployment...")
            replicator.deploy()


if __name__ == "__main__":
    main()
