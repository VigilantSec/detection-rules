---
name: user-field-coverage
description: >-
  Find ES|QL and EQL rules whose alerts would lack user.name, user.id, or
  user.email because an aggregation, BY clause, or KEEP drops them, judge which
  of those rules could take the fields without changing what they detect, and
  propose the query edits. Use when asked which rules are missing user.* on
  alerts, to add user fields to rules, or to review rules filtered by tag
  (for example a Data Source, Domain, or Platform tag).
---

# User-field coverage

Report findings and proposed edits. Edit a rule file only when the reviewer asks you to apply a proposal.

## Words

- **User fields**: `user.name`, `user.id`, `user.email`.
- **Covered**: the field is on the rule's alert output.
- **Per-user group**: a group that already holds one user. Its key is a user identity, or something that belongs to one user, such as a session or a process.
- **Safe addition**: adding the missing user fields to the grouping leaves every group's membership, count, and threshold result as it was.
- **Conflict**: a grouping where adding the user fields would split a group, because the keys that remain are not a per-user group.

## Why a rule loses user fields

Alerts are built from the query's output rows, not from the source documents, when the query aggregates.

- **ES|QL with `STATS`**: only the `BY` keys and the aggregate outputs survive. A later `KEEP` can remove more. A query without `STATS` alerts on source documents and keeps its fields. `INLINE STATS` keeps every input column.
- **ES|QL with several `STATS`**: a field has to survive every stage. One stage that drops it loses it for all later stages.
- **EQL `sequence` and `sample`**: the fields that identify the group are the `by` keys. A plain event query alerts on the event itself and is covered.

## Steps

1. **Pick the rules.** Run the scanner from the repo root. Filter by tag when the reviewer names one. Done when you can state the filter you used and how many rules it matched.

   ```bash
   python3 .claude/skills/user-field-coverage/scripts/scan.py --list-tags
   python3 .claude/skills/user-field-coverage/scripts/scan.py --tag "Data Source: Okta" --exclude-tag vigilant.disabled
   ```

   Filters, all case-insensitive on whole tags except `--tag-prefix`:

   | Flag | Meaning |
   | --- | --- |
   | `--tag T` | The rule has T. Repeat it and every one must match. |
   | `--any-tag T` | The rule has at least one of the `--any-tag` values. |
   | `--exclude-tag T` | Drop rules that have T. |
   | `--tag-prefix P` | The rule has some tag starting with P, such as `"Data Source:"`. |
   | `--path GLOB` | Glob on the repo-relative path. |
   | `--language esql\|eql` | One language only. |
   | `--dir D` | Rule directory under the repo. The default is `rules` and `rules_building_block`. |
   | `--format json` | Full structured facts for every listed rule. |
   | `--all` | Also list covered and non-aggregating rules. |

   Ask the reviewer whether to drop `vigilant.disabled` rules when they did not say. Rules under `rules/_deprecated/` are scanned too; set them aside unless asked.

2. **Read the scanner's verdicts as leads, not answers.** The scanner parses the query and lists, per aggregation, the group keys and the user fields missing. Its verdicts:

   | Verdict | Meaning |
   | --- | --- |
   | `likely-safe` | Every aggregation that loses a user field is keyed by something that looks per-user or per-process. |
   | `review` | At least one such aggregation has keys that do not look per-user, or the rule reads several sources (an EQL sequence whose steps read different datasets, or an ES\|QL `FROM` that spans integrations or an alerts index). |
   | `counts-distinct-users` | An aggregation counts distinct users (`COUNT_DISTINCT` of a user identity) per some other key. The rule exists to find many users sharing that key, so a user field in the group defeats it. Treat as a conflict. |
   | `no-group-keys` | An aggregation has no `BY`. Adding user fields would split one result into one per user. |
   | `projection-drops-user` | The groups carry the fields, but a `KEEP`, `DROP`, or `RENAME` removes them. |
   | `non-aggregating-keep` | No aggregation, but a `KEEP`, `DROP`, or `RENAME` removes the fields. A non-aggregating ES\|QL rule normally alerts on the source document, so confirm in Kibana that the alert really lacks them before editing. |
   | `has-user-fields`, `non-aggregating` | Nothing to do. Shown with `--all`. |

   The scanner does not know the data. A name match such as `user` also catches `kubernetes.audit.user.extra...pod-name`, and a missing match does not make a group a conflict. Done when you have the lead list.

3. **Judge each lead.** Open the rule. Read `name`, `description`, `note`, and the whole query. For each aggregation that loses a field, decide whether its remaining keys make a per-user group. Done when every lead is a safe addition or a conflict, with the reason.

   - A host, source IP, device hash, organization, tenant, or time bucket alone is not a per-user group.
   - `okta.actor.id`, `okta.actor.alternate_id`, `aws.cloudtrail.user_identity.arn`, `Esql.target_user_name`, a session id, and `process.entity_id` are per-user groups. These are examples, not a closed list.
   - A key that holds a user together with another key is per-user when the user alone fixes the other key's value. It is not when one value of the other key spans several users, such as `okta.client.ip`.
   - A threshold on a count of distinct users, or a group whose point is many users acting together, is a conflict even when a user key is present in the query, because the distinct user is a measure and not a key.
   - A global aggregation, with no `BY`, is a conflict.
   - Read the rule's intent, not just its grouping. A rule that looks for many users behind one device, address, or session leaves users out of its group on purpose. A user key somewhere in the `BY` does not make it safe. The scanner flags `COUNT_DISTINCT` of a user identity, and a reviewer must also catch the same idea written another way.

4. **Check that the fields exist.** Adding a field the data does not carry fails ES|QL validation with an unknown column, and in EQL it adds a join condition that events without the field cannot meet. Done when each safe addition is limited to the user fields its data has.

   Use the validator as the field check, because it knows each integration's schema. Draft the edit with all three fields, run `PYTHONPATH=. python -m detection_rules validate-rule <path>`, and drop the field named in each `Unknown field` error. The error names one field per run, so repeat until it passes. Run it on a copy outside `rules/` until the reviewer approves.

   Expect the answer to differ by integration. Okta's schema has `user.name` and not `user.id` or `user.email`. AWS CloudTrail accepts `user.name` and `user.id` but not `user.email`. The Azure sign-in, audit, and Graph schemas each accept a different subset, sometimes none. A field that passes the schema can still be empty in the data, which only a query against real events shows. Elastic Defend passes for all three, but its events rarely fill `user.email`.

   When a sequence fails with `Subquery schema mismatch`, its steps read different schemas and the field is not in all of them. Treat that as a conflict.

5. **Propose the edit** for every safe addition. Done when each proposal shows the changed lines and nothing else.

   **ES|QL**
   - Add the missing user fields to the `BY` of every `STATS` that lacks them. Do this on each stage from the first that drops a field through the last. Skip a field already named in that stage, including as `user.name = VALUES(user.name)`.
   - Add the fields to a `KEEP` that does not cover them. A wildcard such as `user.*` covers all three. Remove a `DROP` or `RENAME` that moves one.
   - Keep each `BY` key in the order it has. Put the added fields before the existing keys, and do not rename any column.
   - A bucketed key such as `BUCKET(@timestamp, 5 minutes)` stays as it is.

   **EQL**
   - Add the fields to the top-level `sequence by` or `sample by`, after the keys already there. If the query has no top-level `by`, add one.
   - When the steps use their own `by` lists, a user field has to be named in every step, so add it to each.
   - Every step's event type has to carry the field. If the steps mix data sources, propose nothing and report the rule under conflicts.

   For a conflict, propose a way to cover the fields without moving the groups, and say it changes the alert's value, not its grouping.

   - ES|QL: aggregate the field rather than group on it, for example `user.name = VALUES(user.name)` in the `STATS`. The alert then carries every user seen in the group as a multi-value field.
   - EQL: there is no equivalent. Report that the rule cannot be covered without changing it.

   Present a conflict as a finding. Do not present the aggregate form as a safe addition.

6. **Validate** any edit you were asked to apply. Run `PYTHONPATH=. python -m detection_rules validate-rule <path>`. Done when each edited rule validates, or the failure is reported with the rule path. Update `updated_date` to today on an applied rule, per `.github/instructions/rules.instructions.md`.

## Report

Order the report: safe additions, conflicts, rules that need a `KEEP` or `DROP` fix only, and rules you could not judge. One entry per rule, with the path, the name, each aggregation's keys, the fields missing, the verdict, and the proposed edit or the reason there is none. State the tag filter and the scanned and listed counts at the top. A rule that is already covered stays off the report.

## Calibration

- A threshold-style `STATS` with no `BY` and a distinct-user count is a conflict.
- Multiple Okta User Authentication Events with Same Device Token Hash counts distinct `okta.actor.id` values per device token hash. It is a conflict even though `okta.actor.alternate_id` is in its `BY`. Its purpose is to find many users on one device, so it must not gain user fields.
- A rule grouped by a host id or a source IP with a count of at least 1 is a conflict. One result per host becomes one result per user.
- Okta Password Spray (Single Source) is a conflict at its second `STATS`, which is keyed by client IP only, though its first `STATS` stays per user through `okta.actor.alternate_id`.
- Okta Brute Force (Multi-Source) groups by `okta.actor.alternate_id` and is a safe addition, but only for `user.name`. The validator rejects `user.id` and `user.email` for the Okta schema.
- Stolen Credentials Used to Login to Okta Account After MFA Reset is `sequence by user.name` over Windows alerts and Okta events. Adding `user.id` or `user.email` to the join would stop the alert step and the Okta steps from matching, so it is a conflict. The scanner marks sequences like this `review` and prints the sources its steps read.
- A `sequence by process.entity_id` on Elastic Defend events is a safe addition for `user.name` and `user.id`, since one process runs as one user. `user.email` passes validation but is rarely filled.
- A rule keyed by `user.name` that lacks `user.id` and `user.email` is a safe addition only where the same data carries them. An identity provider that returns several `user.id` values for one name is a conflict.
- A rule that has the user fields in its groups and loses them in a final `KEEP` needs only the `KEEP` fix.
