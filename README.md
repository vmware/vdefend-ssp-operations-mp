# vDefend SSP Management Pack for VCF Operations

Monitors the health of the Security Services Platform (SSP), and tracks which Distributed Firewall (DFW) rules are hit and which have gone unused.

This management pack is built on the VCF Operations Integration SDK. It is not an official Broadcom product.

## What you get

- Objects

    ```
    SSP Platform
    ├── SSP Feature            (NDR, Malware Prevention, Rule Analysis, and so on)
    ├── SSP Service Category   (Messaging, Analytics, Data Storage, and so on)
    ├── SSP Node
    └── NSX Site
        └── DFW Security Policy
            └── DFW Rule
    ```

- **Two dashboards**, in the `vDefend SSP` folder:

  - **Platform Health**: state, alarms, CPU, memory, storage, backup age, license expiry, features, services, nodes, and sites.
  - **Rule Hits and Unused Rules**: rule totals, the unused rule list, the busiest rules, hygiene per policy, and the unused trend.

- **26 alerts**, covering platform and feature health, capacity, open SSP alarms, NSX site connectivity, backup, licensing, rule hygiene, and the pack's own data quality. Thresholds are symptoms, so you can tune them in VCF Operations.

- **7 list views**, which you can export as CSV. Open SSP alarms of medium severity or higher also appear as VCF Operations events.

## Quick start

### 1. Get the pak

**Download it.** Take the `.pak` from the [latest release](../../releases/latest). The release workflow builds it and pushes the adapter image to GHCR. The image package must be public, because the Cloud Proxy pulls it anonymously.

**No internet on the Cloud Proxy?** Also download `vdefend-ssp-mp-image-<version>.tar.gz` from the same release, and see [Cloud Proxy without internet access](#cloud-proxy-without-internet-access).

**Or build it from source**, if you need your own registry or have changed the code. See [Build from source](#build-from-source) below.

### 2. Install

- In VCF Operations, go to **Integrations > Repository** and add the pak.

### 3. Add an account

- Set **SSP FQDN or IP** and the SSP credential. Accept the certificate when prompted.
- The first collection reports health straight away. Rule usage needs time to build, as explained below.

### Optional: probe your SSP first

- It checks your SSP against the docs the adapter was written from. Any FAIL or WARN points at something that may not work. A report is written to `probe_report.json` and records field names and types only, so it is safe to share.

    ```bash
    pip install requests

    # Without NSX:
    python3 tools/ssp_probe.py --ssp ssp.lab.local --user ops-auditor

    # With NSX:
    python3 tools/ssp_probe.py --ssp ssp.lab.local --user ops-auditor \
        --nsx nsx-vip.lab.local --nsx-user ops-auditor
    ```

This is read-only. Add `--insecure` for a lab with self-signed certificates, or `--ca-file` to trust a specific CA. 

### Build from source

| Requirement | Notes |
| --- | --- |
| Docker | The adapter image must be `linux/amd64`, because that is what the Cloud Proxy runs. Build on an x86_64 Linux Docker host. `build.sh` checks the Docker daemon's platform. On any other platform, such as Apple Silicon, it warns and still runs the tests, then stops with an error before it builds the image. The release workflow builds on an x86_64 runner. |
| Python 3.12 | `build.sh` requires exactly Python 3.12. The Integration SDK 1.2.0 and later supports Python 3.9 to 3.12, but not 3.13 or later. On 3.13 or later pip installs an old 0.5.x SDK, and the build fails. If `python3.12` isn't on your path, set `PYTHON=/path/to/python3.12`. |
| Container registry access | Push access to a registry your Cloud Proxies can reach. Run `docker login` for that registry first. |

- Run the `build.sh` script, supplying the container regstiry and image name:

    ```bash
    tools/build.sh harbor.example.com/vdefend/vdefend-ssp-mp
    ```

The script creates a `venv-build` virtual environment, installs `requirements.txt`, and runs the test suite, so a failing test stops the build. It also sets the base image in `Dockerfile` for the SDK version it installed, so expect a modified `Dockerfile` afterwards.

The pak goes in `build/`. It records your registry and the image digest, so a pak you build points at your registry, not at GHCR.

The Cloud Proxy pulls the image anonymously, so the repository must allow that. If it can't, see [Private Registries](#private-registries) below.

## Configuration

| Setting | Default | Notes |
| --- | --- | --- |
| SSP FQDN or IP | Required | The SSP ingress address |
| NSX Manager VIPs | Empty | Comma separated. Each must match a site onboarded to SSP.</br>See [Should you add NSX Managers?](#should-you-add-nsx-managers) below |
| Unused Rule Threshold | 90 days | No hits for this long means unused |
| New Rule Grace Period | 30 days | Rules created or changed in this period are not judged |
| Exempt Rule Pattern | Empty | Regex on rule and policy names, for example `BREAKGLASS\|^DR-` |
| Rule Hit Source | AUTO | `AUTO`, `SSP_METRICS`, or `NSX_STATISTICS` |
| Maximum Rule Objects | 20000 | Guards VCF Operations against object growth |
| Forward SSP Alarms as Events | true | |
| Validate Certificates | true | Turn off only in a lab |
| Adapter Memory Limit | 1024 MB | See [Scale](#scale) below |

### Should you add NSX Managers?

Yes, if you can. SSP metrics may leave out rules with no hits, so without NSX Managers defined, a zero is inferred from a rule's absence. NSX statistics prove the zero. You can see which applies on each rule, under **Hits | Counter Source**.

| Setup | Rule inventory | Hit counters | Zero-hit rules |
|---|---|---|---|
| SSP only | Rule Analysis API | SSP metrics | Inferred |
| SSP and NSX | NSX Policy API | SSP metrics, with NSX filling gaps | Proven |
| NSX only | NSX Policy API | NSX statistics | Proven |

Without NSX, the Rule Analysis feature must be activated on SSP. Rule Analysis excludes some rule types from its analysis, such as identity firewall and IDS rules, so they may be missing from that inventory.

## How a rule is judged

The hit counters are cumulative, so no single API call can say "no hits in 90 days". Adapters also can't keep state between collections. So each rule's counter and last hit time are stored as metrics in VCF Ops and read back through the Suite API on the next collection. When the counter moves, the rule was hit.

| Usage state | Meaning | Counts as unused |
|---|---|---|
| `ACTIVE` | Hit within the threshold | No |
| `UNUSED_NEVER_HIT` | Counter at zero, and past the grace period | Yes |
| `UNUSED_STALE` | Has hits, but the counter hasn't moved for the threshold | Yes |
| `NEW` | Created or changed within the grace period | No |
| `DISABLED` | Disabled in NSX | No |
| `EXEMPT` | System-owned, ignored in Rule Analysis, or matches the exempt pattern | No |
| `UNKNOWN` | No counter this cycle, so nothing is claimed | No |

The logic is deliberately cautious, because a false "unused" can get a live rule deleted:

- **It starts slowly.** Never-hit rules show on the first collection. A stale rule needs history, and the adapter reads up to 30 days of it from SSP. With the default threshold, expect the first stale rules about 60 days after install.
- **Days Since Last Hit can be a lower bound.** **Last Hit Source** tells you which: `OBSERVED` means the adapter saw the counter move, `HISTORY` came from SSP, and `BASELINE` means the counter was already above zero when tracking began.
- **Missing metrics prove nothing.** If SSP returns no rule rows, or none that match the inventory, rules go to `UNKNOWN` rather than unused. The same applies to one site with no rows.
- **Outages don't restart the clock.** If the Suite API read fails, tracking pauses for that cycle and stored values are left alone.
- **Resets are handled.** A falling counter keeps the known last hit. A deleted and recreated rule starts fresh.

**A quiet rule isn't always a dead rule.** Disaster recovery and quarterly jobs can stay silent for months. Confirm with the rule owner before removing anything.

### SSP 5.2's Unused Firewall Rules Report

> SSP 5.2 adds a CSV report of DFW rules not hit over a selected period. this pack does not currently use it. It makes a useful cross-check while you are validating the pack.

## APIs used

All calls are read-only. POST is used only where the API defines a query that way.

| Data | API |
|---|---|
| Platform status | `GET /ssp/cluster/monitor/platform/status` |
| Feature health | `GET /ssp/cluster/monitor/feature/health` |
| Service categories | `GET /ssp/cluster/monitor/services/status` |
| Sites | `GET /ssp/sites` |
| Open alarms | `POST /ssp/alarms` |
| Backup | `GET /ssp/backup/status` |
| Licensing | `GET /ssp/licensing-client/licenses` |
| Metric keys | `GET /metrics/key-info?resource_type=Rule` |
| Rule hits | `POST /metrics/point-in-time/data` with `fw_rule_stats.hits`, object `Distributed` |
| Rule hit history, nodes, cluster | `POST /metrics/data` |
| Rule Analysis summary | `POST /firewall/rule-analysis/summaries` |
| Rule inventory (SSP) | `POST /firewall/rule-analysis/firewall-rules/action/query` |
| NSX domains, also used by Test Connection | `GET /policy/api/v1/infra/domains` |
| Rule inventory (NSX) | `GET /policy/api/v1/infra/domains/{d}/security-policies[/{p}/rules]` |
| Hit counters (NSX) | `GET /policy/api/v1/infra/domains/{d}/security-policies/{p}/statistics` |
| Prior state | Suite API `POST /api/resources/query`, `POST /api/resources/stats/latest/query` |

The Metrics and Rule Analysis references give paths with no `/ssp` prefix, while the platform APIs have one. The adapter tries the documented path first, then `/ssp`, on a 404.

## Accounts

- **SSP:** the `auditor` role can read every API above.
- **NSX:** a read-only Auditor account is enough.

The account needs Basic authentication. Licensing is limited to `enterprise_admin` and `auditor`. With a role that can't read it, that section reports as failed and the rest carries on.

## Scale

Every rule becomes an object, so check your VCF Operations sizing against your rule count. Measured against a mock on one machine, with two collections per run:

| Rules | Adapter time | Payload | Peak memory, including the mock |
|---|---|---|---|
| 1,000 | About 3 s | 4 MB | 110 MB |
| 5,000 | About 5 s | 20 MB | 250 MB |
| 20,000 | About 10 s | 78 MB | 770 MB |

These figures exclude real API latency, so expect longer on a live system. For rule counts near 20,000, raise **Adapter Memory Limit** to 2048 MB.

## Cloud Proxy without internet access

If the Cloud Proxy can't reach `ghcr.io`, load the adapter image onto it by hand. Cloud Proxies check for a local image first.

1. From the same [release](../../releases/latest), download the `.pak` and `vdefend-ssp-mp-image-<version>.tar.gz`. They must match. The image is the one the pak points at.
2. Copy the image file to the Cloud Proxy. You don't need to unpack it.

    ```bash
    scp vdefend-ssp-mp-image-<version>.tar.gz root@<cloud-proxy>:/tmp/
    ```

3. On the Cloud Proxy, load it:

    ```bash
    docker load -i /tmp/vdefend-ssp-mp-image-<version>.tar.gz
    ```

    The output should read `Loaded image: ghcr.io/vmware/vdefend-ssp-operations-mp:<version>`.

4. Check the image has the right name and tag:

    ```bash
    docker image ls ghcr.io/vmware/vdefend-ssp-operations-mp
    ```

    If the output said `Loaded image ID: sha256:...` instead, or the list is empty, the image has no name. Tag it by hand, using the ID from the load output. `docker image ls -a` also lists unnamed images.

    ```bash
    docker tag <image id> ghcr.io/vmware/vdefend-ssp-operations-mp:<version>
    ```

    Keep the repository name exactly as shown. A different name won't match what the pak points at.

5. Check the Cloud Proxy can find the exact image the pak pins. The digest is in the `.conf` file inside `adapter.zip` inside the pak.

    ```bash
    docker image inspect ghcr.io/vmware/vdefend-ssp-operations-mp@sha256:<digest> --format '{{.Id}}'
    ```

    An image ID means the image is in place. `No such image` means the Cloud Proxy will still try to pull it, so use a private registry instead (see below).

6. Install the pak from **Integrations > Repository** as usual.

Repeat steps 2 to 5 on every Cloud Proxy that runs the adapter.

## Private registries

The SDK documents two options when the Cloud Proxy can't pull anonymously:

- **For testing:** build as usual, then on the Cloud Proxy run `docker login` and pull the image with the same digest before installing. Cloud Proxies check for a local image first. The digest is in the `.conf` file inside `adapter.zip` inside the pak.
- **For a dark site:** push the image to a private registry the Cloud Proxy can reach, and set `container_push_repository` in `config.json` if the push and pull addresses differ.

## Known limits

- DFW rules only. Gateway Firewall rules are not included.
- With NSX inventory, only rules under `/infra/domains` are read. Rules in NSX projects and VPCs are not listed, although any that SSP metrics report still appear, with limited detail.
- Built to the SSP 5.2 API references. Older releases may differ. For example, the 5.0 docs describe metric times in seconds, and 5.2 uses milliseconds.
- One NSX credential is used across all sites of an adapter instance.
- The API references don't say whether `fw_rule_stats.hits` history is a running total or a daily count. The adapter works it out from the shape of the series.
- Published sources disagree in places, such as the backup list key (`result` in the OpenAPI spec, `results` in Broadcom's Terraform provider). The adapter accepts both, and the probe shows which your SSP returns.

## Troubleshooting

| Symptom | Where to look |
|---|---|
| Anything looks wrong | **Collection \| Last Errors** on the SSP Platform object |
| Test Connection fails with a TLS error | Accept the certificate, or check it covers the address you entered |
| All rules show `UNKNOWN` | **Rules \| Hit Source**. Run the probe to see whether SSP returns rule rows |
| Rule objects have no usage state | **Rules \| Usage Tracking Healthy** is 0, so the Cloud Proxy can't read the Suite API |
| Rules are missing | **Rules \| Inventory Source**. Activate Rule Analysis or add NSX Managers |
| Docker can't find `base-adapter` | `tools/build.sh` sets this from your SDK. If you run `mp-build` directly, run `tools/set_base_image.py` first |
| Adapter logs | On the Cloud Proxy, see the adapter container's `/var/log/adapter.log`, or run `mp-test` locally |

To run the adapter locally, copy `connections.example.json` to `connections.json`, fill it in, and run `mp-test`. That file holds credentials in plain text and is in `.gitignore`.

## Development

```bash
pip install -r requirements.txt
pytest tests                  # Needs no SSP, NSX, or Docker
python3 tools/gen_content.py  # After changing alerts, views, or dashboards
```

Alerts, views, dashboards, and icons are generated from `tools/gen_content.py`. Change them there, not in `content/`. Once a dashboard is live, you may prefer to refine it in the UI and export it over the generated file, as the SDK recommends.

```
app/            Adapter code
  adapter.py    Entry point called by the collector
  definition.py Object model, which becomes describe.xml
  collector.py  Builds objects from API data
  rule_collector.py, rule_model.py, state_store.py   Rule usage pipeline
  ssp_client.py, nsx_client.py, http_client.py       API clients
content/        Alerts, traversal, views, dashboards
tools/          Probe, build script, content generator
tests/          Mock APIs and the test suite
```

## Sources

- [SSP Terraform provider, with the SSP 5.2 OpenAPI spec](https://github.com/vmware/terraform-provider-ssp)
- [How to Use Metrics APIs](https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/vdefend/security-services-platform/5-0/onboarding-and-managing-platform/metrics/how-to-use-metrics-apis.html)
- [SSP Metrics API](https://developer.broadcom.com/xapis/ssp-metrics/latest/operation-index/)
- [Firewall Rule Analysis API](https://developer.broadcom.com/xapis/firewall-rule-analysis/latest/)
- [SSP 5.2 Release Notes](https://techdocs.broadcom.com/us/en/vmware-security-load-balancing/vdefend/security-services-platform/5-2/release-notes/security-services-platform-52-release-notes.html)
- [VCF Operations Integration SDK](https://github.com/vmware/vmware-aria-operations-integration-sdk)

## License

See [LICENSE.md](LICENSE.md). Third-party files, with their own licences, are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
