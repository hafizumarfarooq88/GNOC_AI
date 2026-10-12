-- Default GNOC policy settings. Safe to re-run: existing values are never overwritten,
-- so changes GNOC makes in the portal survive upgrades.
INSERT INTO gai.settings (key, value, description, updated_by) VALUES
  ('naming.created_object_prefix', '"DTA_"',
   'Prefix on every object GAI creates on FMC (matches Cisco Firewall Expert).', 'seed'),
  ('naming.created_description', '"Deployed_Through_API"',
   'Description set on every object GAI creates.', 'seed'),
  ('fmc.max_batch_size', '10',
   'Maximum objects or rules per FMC bulk API call.', 'seed'),
  ('edit_policy.allow_edit_existing_rules', 'true',
   'Whether GAI may widen an existing permit rule instead of adding a new one.', 'seed'),
  ('edit_policy.never_edit', '["deny_rules", "mandatory_section", "rules_owned_by_other_fcr", "rules_with_expiry"]',
   'Rules GAI must never edit.', 'seed'),
  ('edit_policy.never_modify_shared_groups', 'true',
   'Never add members to an object-group referenced by other rules; create a new object instead.', 'seed'),
  ('license.recheck_max_age_hours', '24',
   'Re-check a device''s licenses live before planning if the stored check is older than this.', 'seed'),
  ('jira.mode', '"polling"',
   'How new FCRs arrive: polling (phase 1) or webhook.', 'seed'),
  ('jira.poll_interval_seconds', '60',
   'Jira polling interval.', 'seed')
ON CONFLICT (key) DO NOTHING;
