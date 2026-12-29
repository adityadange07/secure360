# Secure360 SOC sensor deployment

Milestone 6 establishes a staged path for adding SOC sensors without changing
the default PostgreSQL and Valkey development stack. No sensor starts with the
root Compose file. Start one sensor or analysis workflow at a time and check
`free -h` and `docker stats` before adding another.

## Offline network analysis

Zeek's official Docker image is used only for offline PCAP analysis. It has no
network, sees the capture directory read-only, and writes logs under
`infrastructure/soc/output/zeek`. The `lts` image tag follows Zeek's current LTS
line; pin an approved version or image digest before using it in a controlled
or repeatable environment.

```bash
mkdir -p infrastructure/soc/pcap infrastructure/soc/output/zeek
cp /path/to/authorized-capture.pcap infrastructure/soc/pcap/
docker compose -f infrastructure/soc/compose.yml --profile zeek pull zeek
docker compose -f infrastructure/soc/compose.yml --profile zeek run --rm zeek \
  -r /pcap/authorized-capture.pcap
ls infrastructure/soc/output/zeek
```

Use authorized captures only. Capture and output directories are ignored by
Git because packet data and detections may be sensitive.

Suricata can also inspect a PCAP offline. On Ubuntu, follow the official OISF
stable installation instructions and fetch a ruleset with `suricata-update`
before running the helper:

```bash
bash scripts/soc-suricata-pcap.sh /path/to/authorized-capture.pcap
```

The helper writes EVE and other Suricata logs to
`infrastructure/soc/output/suricata`. It does not configure live packet capture
or require elevated privileges. Do not enable live capture until the intended
interface, HOME_NET, ruleset, and host access have been reviewed.

## Endpoint and host monitoring

### Wazuh

Use the versioned official `wazuh/wazuh-docker` deployment and its single-node
Compose configuration when the host has enough spare capacity. Wazuh's current
Docker requirements list 8 GB RAM and 50 GB free disk as minimums for its
single-node stack. On this 16 GB development machine, treat it as a separate
work session: stop unrelated memory-heavy containers and builds, monitor memory
and disk, and do not run the multi-node deployment. Keep the dashboard bound to
localhost until authentication and TLS are configured. Do not publish agent or
cluster ports to untrusted networks.

Follow the upstream deployment and requirements pages for the current version,
sysctl prerequisites, certificate generation, ports, and startup commands.
Do not copy a moving upstream Compose file into Secure360 without pinning and
reviewing its release and image tags.

### Falco

Falco observes host or container activity and may need kernel drivers, eBPF
features, or extra Linux capabilities. It is not part of this project's Docker
Compose stack. Follow Falco's current install method for the host kernel and
choose the least-privileged supported mode; never grant broad host privileges
just to make a containerized sensor start.

### Velociraptor

Velociraptor server and client deployment is deferred to a dedicated lab step.
Generate and review server/client configuration first, keep the GUI bound to
localhost, and enroll only explicitly authorized synthetic or lab endpoints.
Do not install a client agent on this host as part of the default development
setup.

## Integration boundary

These sensors currently produce their native output. Secure360 does not yet
ingest or normalize their alerts. A later integration milestone should define
per-source schemas, authentication, replay handling, retention, and mapping to
the security-event API before connecting any sensor to the API.
