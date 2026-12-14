# M1 generation-2 evidence preservation and main-branch policy

The accepted milestone covers the merged P0, T1 and T2 installed set on hosted
Ubuntu with Python 3.11 and 3.12. Core is pinned to
`6d75cfe08af95992dddffab13ae3019aa9c41350`. R4/R5 collect real-host evidence
and R6 requires independent review after M1. The historical qualification
and the current preservation work have separate receipts.
[Generation transition](../../requirements/generations/transitions/0002-activate-m1-gen2.json)
· [Dated closure record](https://github.com/diazMelgarejo/orama-system/pull/539)

1. **Preserve the exact artifacts.** Fetch both original ZIPs from run
   `39070456148`. Verify each archive against its Actions digest and the
   generation inventory, and verify all 19 sealed files per Python cell.
   Record the extra unsealed status file separately. A missing archive or
   mismatched digest stops publication. Preserve original bytes.
   [Run](https://github.com/oramasys/oramasys/actions/runs/39070456148)
   · [Inventory](../../requirements/generations/m1-gen2/generation.json)
   · [Sealed digests](../../requirements/generations/m1-gen2/evidence/sealed-digests.json)
2. **Verify the retained copy.** Before artifact expiry on January 15, 2027,
   publish the verified archives as prerelease `m1-gen2-evidence-2026-10-17`
   at harness `902d2a8edc3fb1b9f7a91fe93a8aca6f4f000100`. Check for an
   existing tag and release first. Redownload the release assets and repeat
   the archive and member checks. Record the tag target, release URL, asset
   IDs and digests in Orama's dated closure record only after readback.
3. **Retain install provenance.** Inspect the qualification logs for a fresh
   non-editable install, the Python cell and Core's full PEP 610 commit ID.
   Identify which run proves each claim. GitHub deletes Actions logs after
   its retention period, so run links alone will not let later reviewers
   inspect them. Fetch each relevant job log (`gh run view <run> --job <job>
   --log`, or `gh api repos/oramasys/oramasys/actions/jobs/<job-id>/logs`)
   and keep either the full log or a bounded excerpt that shows the install,
   interpreter version and PEP 610 lines. Record beside each retained log the
   repository, run ID and attempt, job ID and name, Python cell (3.11 or
   3.12), commit SHA, retrieval date in UTC and the SHA-256 of the retained
   bytes. Scrub secrets and absolute local paths before publishing, and
   digest the scrubbed copy, noting any redaction. Store the logs and this
   record as additional assets on the step 2 prerelease, the repository's
   durable evidence location, and check them by redownload and digest.
   The dated closure record already identifies corroborating merge and PR
   runs.
   [Merge CI](https://github.com/oramasys/oramasys/actions/runs/39072373596)
   · [PR CI](https://github.com/oramasys/oramasys/actions/runs/39074960305)
4. **Reconcile effective main protection.** The December 7 read of branch
   rules showed both test jobs and all six offline oracle cells (production,
   policy-r3, core-r3 on 3.11 and 3.12), plus the two Core gate checks.
   Preserve these and existing protections. Confirm admin enforcement and
   required reviews remain disabled under the intended policy. The classic
   protection endpoint returned HTTP 403 to this session, so its settings
   remain unverified. Change only a verified discrepancy, then read back
   effective rules. On an API refusal, record the error and supply the
   operator the exact command for the outstanding discrepancy.
   [Effective rules](https://api.github.com/repos/oramasys/oramasys/rules/branches/main)

The evidence and branch-policy receipts feed Orama's forward closure record.
The legacy private-literal gate has its own canonical Orama implementation
and PT sync sequence. It requires no M1 pin change.
