# SNMPathy

**Self-hosted network monitoring: SNMP polling, syslog ingest, uptime checks, alerting,
Grafana-style dashboards and reporting in one small Python service.**

SNMPathy covers the everyday jobs of tools like Zabbix, Observium, PRTG, Uptime Robot,
Auvik, the Nagios family (distributed monitoring, Fusion, Log Server, Network Analyzer)
and a lightweight ELK stack:

| Area | What you get |
|---|---|
| **SNMP polling** (Observium / PRTG style) | v1, v2c and v3 (auth + priv). Auto-discovery of system info, vendor, every interface (64-bit counters when available), CPU, memory, storage and load averages. Custom OIDs per device. Traffic, utilisation, errors and discards per port. Reboot and port up/down detection. |
| **Syslog** (ELK style) | UDP and TCP listeners (RFC 5424, RFC 3164, RFC 6587 framing, Cisco / Juniper / FortiGate variants). Full-text search, filters by host / app / severity / facility / time, volume histogram, top-N facets and live tail. |
| **Uptime checks** (Uptime Robot / Nagios style) | ICMP ping, TCP port, HTTP(S) (status code, keyword, TLS certificate expiry), DNS, SNMP, **Nagios plugins** (exit codes, perfdata graphed) and **passive checks** (results pushed in, NRDP-style, with freshness checking) with retry-before-down, outage history, 90-day uptime bars and a public status page. |
| **Network discovery** | Scan CIDR blocks and ranges with ping, TCP ports and SNMP (several communities / SNMPv3 users), see what answers, and add devices automatically or with one click. Scans can repeat on a schedule and run from a remote site. |
| **Online / offline rules** (Nagios style) | A device is judged on every method that watches it (SNMP polling, ping, TCP, HTTP, plugins): online if *any* responds (default), only if *all* respond, or if *N* respond. One failing method shows the device as *degraded*, not down. Parent devices make downstream devices *unreachable* instead of alerting for each. |
| **Remote collectors** (Nagios distributed / PRTG remote probes / Auvik collectors) | Install a collector at each site with a one-line command (downloaded from your server). It connects out over HTTPS, polls and checks the site's devices locally, buffers results through WAN outages and runs network scans there. |
| **Network map** (Auvik style) | Topology drawn from LLDP / CDP neighbours in tidy, non-overlapping site boxes, with live device status and link utilisation, unmanaged neighbours, manual links, and drag-and-drop moving of devices between sites. |
| **Network Analyzer** (Nagios Network Analyzer style) | Built-in NetFlow v5/v9, IPFIX and sFlow collector: bandwidth by talker, application, protocol or exporter; top talkers, destinations, applications, conversations; per-host drill-down; bandwidth alerts and a traffic report, next to SNMP interface bandwidth. |
| **Fusion** (Nagios Fusion style) | One tactical dashboard across several SNMPathy servers: totals, per-server health, merged problems and alerts, cross-server top metrics. |
| **Alerting** (Zabbix style) | Threshold rules on any metric (with wildcards), device-unreachable, check-down and syslog pattern rules. Pending → alerting → resolved lifecycle, "for" durations, acknowledgements, maintenance windows. Notifications via email, Slack / Mattermost, Microsoft Teams, Discord, PagerDuty and generic webhooks. |
| **Dashboards** (Grafana style) | Built-in, editable dashboards with 13 panel types, a time-range picker, auto-refresh, light / dark themes, a kiosk / TV mode and a JSON model editor. Five dashboards ship ready to use. |
| **Grafana integration** | A Grafana JSON data-source endpoint at `/grafana`, plus five pre-built Grafana dashboards that are provisioned automatically by the Docker Compose stack. |
| **Reporting** | Availability / SLA, device health, bandwidth with 95th percentile and data volume, syslog summary and alert history. Each report can be viewed in the browser, exported to CSV, printed or saved as PDF, and scheduled for daily, weekly or monthly delivery by email, chat or webhook. |
| **Everything is an API** | A REST API with interactive OpenAPI docs at `/docs`. Configuration can be exported and imported as JSON. |

It runs anywhere Python 3.10+ runs (**Windows, macOS, Linux**) or in **Docker**. There is
nothing else to install: data lives in a single SQLite file.

---

## Quick start

### Try it with simulated devices (30 seconds)

```bash
pip install .
snmpathy demo
```

Open <http://localhost:8080>. Demo mode creates seven simulated devices (switches, a
firewall, servers, a NAS, a flaky branch router and an access point), five web / TCP / DNS
checks, a week of history and a live syslog feed, so every page, dashboard and report has
data. It uses its own database (`snmpathy-demo.db`), and you can add real devices alongside
the simulated ones.

### Linux / macOS

```bash
python3 -m venv ~/.snmpathy && source ~/.snmpathy/bin/activate
pip install .                      # from a checkout of this repository
snmpathy init-config               # writes snmpathy.yaml (optional)
snmpathy serve --config snmpathy.yaml
```

### Windows (PowerShell)

```powershell
py -3 -m venv $env:USERPROFILE\snmpathy
& $env:USERPROFILE\snmpathy\Scripts\Activate.ps1
pip install .
snmpathy serve
```

To run it as a Windows service see [`deploy/windows`](deploy/windows). The syslog port
needs an inbound firewall rule: `New-NetFirewallRule -DisplayName SNMPathy-Syslog -Direction Inbound -Protocol UDP -LocalPort 5514 -Action Allow`.

### Standalone executable (no Python needed to run it)

**Download it**: every change to `main` is built by CI and published on the
[latest release](https://github.com/OccuviteASI/SNMPathy/releases/latest) page:
`SNMPathy-windows.exe` (rename it to `SNMPathy.exe`) and `SNMPathy-linux`. (No macOS build is
published for now; on a Mac, build it yourself or run from Python.)
Put it in a folder of its own and double-click it. Nothing else needs to be installed, and the
tray's **Update SNMPathy** keeps it up to date.

**Or build it yourself**: build a single-file `SNMPathy.exe` (Windows) or `SNMPathy` (macOS / Linux) and store it in
your **Claude folder**, next to KASTR, DiskWorks and LinkTest:

```text
Windows:        scripts\build_executable.cmd          (double-click, or run from a prompt)
macOS / Linux:  ./scripts/build_executable.sh
```

The script builds in an isolated environment under `build/`, smoke-tests the result and
copies it into `<Claude folder>/SNMPathy/`. It finds the Claude folder by looking for the
one that contains KASTR, DiskWorks or LinkTest, starting with the folders above this
repository and then `~`, `~/Documents` and OneDrive. It also writes a default
`snmpathy.yaml` and a `README.txt` there. Rebuilding replaces only the executable:
the database and configuration are kept. Use `--dest <folder>` or the `SNMPATHY_EXE_DIR`
variable to store it somewhere else, or `--no-copy` to only build into `dist/`.

```text
Claude/
├── DiskWorks/
├── KASTR/
├── LinkTest/
└── SNMPathy/
    ├── SNMPathy.exe      double-click: starts the server and opens http://localhost:8080
    ├── snmpathy.yaml     configuration (edit, then restart)
    ├── snmpathy.db       all data (created on first start)
    └── README.txt
```

The script prints `step 1/4` to `step 4/4` as it runs and ends with **BUILD OK** or
**BUILD FAILED**. If it fails, the cause is the first `ERROR` line above that message;
run the script again with `--fresh` to rebuild its environment from scratch. The build
uses its own pip cache in `build/pip-cache`, so pip's "Cache entry deserialization
failed" warnings from a shared cache don't apply.

The packaged app keeps its database and configuration next to the executable, whatever
directory it is started from. PyInstaller builds for the OS it runs on. CI also builds the
Windows and Linux executables on every push; download them from the run's
*Artifacts* section.

### Proxmox (or any VM): the SNMPathy ISO

An Ubuntu 26.04 LTS Server ISO that installs SNMPathy (about 3 GB, too large for a GitHub
release). Either build it once on the Proxmox host, as root:

```bash
curl -fsSL https://raw.githubusercontent.com/OccuviteASI/SNMPathy/main/scripts/iso/build-iso.sh | bash
```

or let GitHub build it: *Actions → ISO → Run workflow*. When it finishes (about 10 minutes), the
run's page offers `snmpathy-iso` for 7 days; download it, unzip it, and upload the ISO in Proxmox
(*local → ISO Images → Upload*).

It downloads the newest Ubuntu 26.04 LTS server ISO (checked against Ubuntu's checksums) and the latest
SNMPathy release, and writes `snmpathy-ubuntu-26.04.x-v<version>.iso` into the host's `local`
ISO storage. Create a VM from it (2 cores, 2-4 GB memory, 32 GB disk or more; BIOS or UEFI;
any CPU type, Proxmox's default `x86-64-v2-AES` included) and choose at the boot menu, which waits
for a choice:

* **Install SNMPathy server (erases this disk)**: the full SNMPathy, web UI on port 8080, syslog
  on 514, flows on 2055 / 4739 / 6343 (opened in the firewall).
* **Install SNMPathy collector (erases this disk)**: a collector. After the install, on the
  server: *Collectors → Add collector*, then on the collector: `sudo snmpathy-pair '<setup code>'`.

The installer asks for the network, hostname, user and password; the rest is automatic. Log in
afterwards: the console and SSH show SNMPathy's address and the next steps. Set the Server admin
passcode with `sudo snmpathy admin-passcode set` (a server without a desktop has no local browser
to open Server admin), and restore a backup from your old SNMPathy under *Server admin → Backup
and restore* to move it here.

SNMPathy then keeps itself up to date from GitHub (`snmpathy-update.timer`: 5 minutes after boot,
then daily); collectors follow their server's version. The ISO is only needed again to set up
another machine. On an existing Ubuntu VM or container, `scripts/iso/install-snmpathy.sh --role
server` (or `collector`) sets up the same thing.

### Docker

```bash
docker compose up -d                 # SNMPathy only
docker compose --profile grafana up -d   # SNMPathy + Grafana with dashboards pre-provisioned
```

* SNMPathy: <http://localhost:8080>
* Grafana (optional profile): <http://localhost:3000> (admin / admin on first login)
* Syslog: UDP and TCP port **514** on the host, mapped to 5514 in the container

Data is kept in the `snmpathy-data` volume. To try the demo in Docker:
`docker build -t snmpathy . && docker run --rm -p 8080:8080 snmpathy snmpathy demo`.

---

## Using SNMPathy

**Sorting tables.** Click any column heading to sort a table by it (click again to reverse);
this works on every list, including dashboard tables. Numbers sort by value with their units
(`42 Gbps` > `900 Mbps`), times by when they happened, IP addresses numerically, and status
columns put problems first. Empty values stay at the bottom, and each page remembers your
choice.

### Add devices

Go to **Devices → Add device** and enter the hostname or IP and the SNMP credentials. Use
**Test SNMP** to confirm they work before saving. Each new device gets a ping check
automatically; untick that option if you don't want one. Discovery runs straight away and
then every 6 hours.

From the command line:

```bash
snmpathy add-device core-sw01 10.0.0.1 -c public --tag core
snmpathy add-device fw01 10.0.0.2 -v 3 -u monitor -a sha -A 'authpass' -x aes -X 'privpass'
```

The built-in SNMP tools work on every platform, including Windows where net-snmp is not
usually installed:

```bash
snmpathy get 10.0.0.1 1.3.6.1.2.1.1.5.0
snmpathy walk 10.0.0.1 1.3.6.1.2.1.2.2.1.2
snmpathy discover 10.0.0.1 -c public      # shows exactly what would be monitored
snmpathy ping 10.0.0.1
```

**What is collected:** sysDescr / sysObjectID / uptime / location / contact, vendor
detection (40+ vendors), ifTable / ifXTable, HOST-RESOURCES CPU and storage, and UCD-SNMP
load and memory. **Custom metrics:** on a device's *Metrics* tab, add any numeric OID as
a gauge, counter (converted to a rate) or ratio.

**Vendor-specific metrics** are added automatically when discovery recognises the device
(by sysObjectID, or by probing devices that report a generic Net-SNMP ID):

| Vendor | What is collected (private MIB) |
|---|---|
| **Rajant** BreadCrumb (RAJANT-CORPORATION-MIB, enterprise 34861) | model / serial / firmware, system temperature, free memory, CPU (from the idle counter when HOST-RESOURCES is absent), InstaMesh packets received / sent / dropped / floods dropped, per-radio (wlan0-3) frequency and noise floor, GPS position and satellites. The Rajant MIB has no per-peer table, so mesh peer signal is not available over SNMP |
| **Ubiquiti airMAX** (UBNT-AirMAX-MIB) | model / firmware (IEEE 802.11 MIB), frequency, TX power, signal, noise, CCQ, TX / RX rate, station count, airMAX quality / capacity / airtime, temperature, memory; per station: signal, CCQ, airMAX capacity, TX / RX rate and capacity, latency, distance, traffic. Stations appear on the map |
| **Ubiquiti UniFi** APs (UBNT-UniFi-MIB) | model / firmware, clients per SSID and band, CCQ, traffic per SSID, channel and TX power, channel utilisation (total, own RX / TX, other networks) per radio |
| **Ubiquiti UISP / airFiber** (UBNT-AirFIBER-MIB, UBNT-AFLTU-MIB, UI-AF60-MIB) | airFiber classic: link capacity, local and remote RX power per chain, radio temperatures, link state and uptime, distance, RF traffic. LTU / airFiber 5XHD and airFiber 60 / Wave: CPU, memory, frequency and per station RSSI / remote RSSI, SNR, MCS, capacity, latency, distance, traffic. Links appear on the map |
| **Ubiquiti EdgeMAX / EdgeSwitch** (UBNT-EdgeMAX-MIB, EdgeSwitch-BOXSERVICES-PRIVATE-MIB) | EdgeRouter / UFiber / UISP Fiber OLT / EdgePower: model, serial, firmware, temperatures, fans, PoE output. EdgeSwitch and first-generation UniFi switches: model, serial, firmware, CPU, memory, temperatures, fan speed and state, PSU state. Newer UniFi switches and gateways only expose standard MIBs (interfaces, CPU, memory, PoE) |
| **Tachyon Networks** TNA-30x (TACHYON-MIB, enterprise 57344) | model / serial / firmware, CPU %, memory %, CPU / modem / radio temperature, radio TX power, frequency and channel width, peer count, and per peer: RSSI, SNR, TX / RX PHY rate, TX / RX MCS, link uptime, distance and traffic. Peers also appear as **wireless links on the network map** |

Any switch that implements the standard POWER-ETHERNET-MIB also gets PoE budget and power
used. Example alert rules: `wireless.rssi < -70` (instance glob per peer), `wireless.snr < 10`,
`wireless.ccq < 80`, `radio.channel_util > 70`, `hw.temperature > 75`, `hw.psu_state != 2`. Devices discovered before an upgrade pick these up at their next
rediscovery (every 6 hours) or immediately with **Rediscover** on the device page.

### Change SNMP settings later

Open the device and click **Edit** (or **Change SNMP settings** next to the SNMP line on
the device page). The **Community string** field sits next to **Version** for v1 / v2c;
with v3 it is replaced by the user, auth and privacy fields. Saving new credentials
triggers a fresh discovery. To change many devices at once (for example after rotating a
community), tick them in the **Devices** list and use **Edit SNMP / settings…**: only the
fields you tick are changed.

### Scan the network and add devices automatically

**Devices → Scan network → New scan**. Enter targets such as `10.0.0.0/24, 10.0.1.1-50,
192.168.5.10` (plus optional exclusions), the SNMP communities and SNMPv3 users to try
(**+ Add community** / **+ Add SNMPv3 user**; tried in order, the one that answers is saved),
and optionally TCP ports (e.g. `22, 443, 3389`) so hosts that block ping are still found.
Each responding host is listed with its ping time, open ports, SNMP version, sysName,
vendor, MAC address and description; hosts you already monitor are marked.

* **`public` is always tried**: after the communities you list, every scan also tries the
  `public` community, and hosts that answer it are added as devices straight away (even when
  *Add automatically* is *No*). Untick *Always add hosts that answer the "public" community*
  on a scan to only list them.
* **Add automatically**: *Hosts that answer SNMP* or *Every host that answers*. New
  devices get the credentials that worked, the scan's tags, location and online rule,
  a ping check if they answered ping (or a TCP check if only a port answered).
* **Pick by hand**: tick results and click **Add selected as devices**.
* **Repeat**: hourly, every 6 hours, daily or weekly, so new devices appear on their own.
* **Run from**: this server, or a remote collector to scan another site's network.
* **Edit**: change a scan's targets, credentials, schedule or adding rules later with **Edit**
  on the scan list or the scan's page (**Save & run now** re-runs it straight away).
* **Results**: the scan list and each scan's page follow a running scan live (addresses scanned,
  hosts answering so far). When a run finishes they show that run: **Found** is the hosts that
  answered and are not devices yet (with how many answered in all), **Added** is the devices the
  run added (with the total over all runs). A rescan that finds nothing new shows 0 and 0.

From the command line (prints results; `--add snmp|alive` also adds them to the database):

```bash
snmpathy scan 10.0.0.0/24 -c public -c s3cret --tcp 22,443 --add snmp --tag lab
```

### Brand tags

When discovery or a network scan detects who made a device, SNMPathy tags it with the brand:
`Cisco`, `Ubiquiti`, `Rajant`, `Tachyon`, `Westermo`, `Juniper`, `Fortinet`, `Synology`, ... The brand
comes from the SNMP sysObjectID (or a vendor MIB such as Ubiquiti's); devices that only
report a generic Net-SNMP agent are recognised from their description (Synology, QNAP,
pfSense, OPNsense, MikroTik, UniFi, Proxmox, ...).

Devices that do not answer SNMP (most home and small-office gear) are recognised two more ways:

* **They are asked.** Scans send each answering host a **Ubiquiti discovery** packet (UDP
  10001: UniFi / airMAX / EdgeRouter reply with their model, e.g. `U6-Lite`, firmware and name)
  and a **UPnP** search (UDP 1900: routers, TVs, speakers, printers and NAS boxes reply with a
  description naming their manufacturer and model, e.g. `NETGEAR` `Nighthawk R7000`). The model
  and firmware show in scan results and on the device page. Untick *Ask devices for their
  model* on a scan to skip this. Devices you already have are asked once a day (and by **Tag
  existing devices now**).
* **Their MAC address.** Once a device answers a ping, the scanning machine's ARP table holds
  its MAC, and the first half of a MAC is registered to its maker. SNMPathy uses
  **Wireshark's maker list** (the IEEE registries, kept current, including the smaller MA-M /
  MA-S blocks), downloaded into the data folder next to the database and refreshed weekly
  (**Settings → Device tagging → Refresh maker list** does it now; Wireshark's list is
  GPL-licensed, so it is downloaded rather than shipped). Until then, an IEEE list bundled with
  SNMPathy is used. The computer's own ARP table only covers its own subnet; for devices on
  **other subnets / VLANs**, SNMPathy reads the ARP table of the router between them over SNMP
  (`ipNetToPhysicalTable` / `ipNetToMediaTable`, every 10 minutes and after each scan) from any
  device it polls that forwards traffic (`ipForwarding` = 1): a UniFi gateway, pfSense,
  OPNsense, MikroTik, EdgeRouter or Cisco router polled over SNMP is enough. The device page
  shows which router a MAC came from.

Every known maker becomes a tag: the familiar name for well-known brands (`Ubiquiti`,
`TP-Link`, `Sonos`), otherwise the maker's name without "Co., Ltd", "Technology" and city
names (`Shenzhen Bilian Electronic Co.,Ltd` → `Bilian`, `Espressif Inc.` → `Espressif`).
Randomised MACs (phones, laptops with private addresses) give no tag. Plain Linux servers get
no brand tag.

Use the tags to filter **Devices** or to scope an alert rule (*Device tag*). Your own tags are
never changed; if you delete a brand tag from a device it is not added back, and if a
different device later answers at that address the old brand tag is swapped for the new one.
Existing devices are tagged when SNMPathy starts. Turn it off, or tag existing devices on
demand, under **Settings → Device tagging** (API: `GET/PUT /api/system/brand-tags`).

### Online / offline rules: one failing method is not an outage

A device is watched by SNMP polling and by every check linked to it (ping, TCP, HTTP,
plugins). **Edit device → Online / offline rule** decides how they combine:

| Rule | Online when |
|---|---|
| Any method responds (default) | at least one of SNMP, ping, … answers. A device that pings but whose SNMP agent hangs (or that blocks ICMP but answers SNMP) stays **online** and is flagged **degraded** |
| Every method responds | all of them answer |
| At least N methods respond | N or more answer |
| SNMP only / checks only | just that kind of method decides |

Also per device: *SNMP failures before SNMP counts as down*. Per check: *Counts toward the
linked device's online/offline status* (untick for, say, a web check on a server whose
website being down is not the server being down).

The device page shows each method with its state, the overall verdict and the 30-day
device uptime; uptime and health reports include **availability by device**. The
**Device offline** alert starts alerting only when the rule says the device is offline, and the
**Availability check down** rule skips checks on devices that are still online (untick
*Ignore failing checks on devices that are still online* on the rule to be told anyway).

**Parents (Nagios-style unreachable):** set a device's **Parent device** (its upstream
switch or router, or let **Network map → Set parents…** fill them in from the topology).
When the parent is down, its children are shown as **unreachable** rather than down and
do not raise their own alerts. Devices behind an offline collector that this server cannot
reach either are unreachable too.

### Remote sites: collectors

A **collector** is SNMPathy running at another site (Windows, Linux, macOS or Docker).
It connects *out* to the main server over HTTP(S), so the site needs no inbound firewall
rules or VPN, then:

* pulls the devices and checks assigned to it, polls SNMP and runs checks on their own
  schedules (like Nagios distributed monitoring with passive results),
* keeps results on disk while the main server is unreachable and replays them with their
  original timestamps, so graphs and uptime have no gaps,
* runs discovery, *check now* and network scans for the main server.

**Install one with SNMPathy Collector** (Windows or Linux): **Collectors → Add collector**
shows download buttons for **SNMPathy Collector**, the small site app (no web UI, database or
dashboards), and a **setup code**. Run SNMPathy Collector on the site computer and paste the
code. The setup asks what this computer should be:

* **Collector**: it runs in the tray (status icon; *Start at login*, *Update SNMPathy Collector*,
  *Change setup…*, *View log*, *Quit*) and does the collector's work for the server, or
* **Full SNMPathy server**: it downloads the full SNMPathy from your server, starts it on a free
  port (opening the firewall for it if you tick that) and adds it to your server's **Fusion**
  dashboard in place of the collector.

**Server address:** the dialog shows the address collectors use to reach the server, and the
setup code and install commands follow it. Opened on the server itself (`localhost`), it uses the
server's network address instead; change it if the site reaches the server another way (a name,
VPN or public address), or set `public_url` in `snmpathy.yaml` to always use one address. The
collector's setup window also has a **Server address** field, so a code made with the wrong
address can be corrected there.

Your server fetches the SNMPathy Collector files from the GitHub release the first time
someone downloads them and keeps them in its `downloads` folder.

**Updates:** collectors update themselves to the server's version. After you update the server,
each collector downloads the matching build from it within a few minutes and restarts (unsent
results are kept). The Collectors page marks any collector that is still older than the server.
To turn it off, put `auto_update: false` in the collector's `collector.yaml`. Collectors older
than 0.7.13 need one manual update (tray: *Update SNMPathy Collector*, or run the install command
again).

**Or install it as a service with one command** (no setup window): the same dialog shows the
collector's token and copy-paste commands. Each downloads the collector **from your SNMPathy
server** and sets it up as a service:

```powershell
# Windows (elevated PowerShell): scheduled task at startup, restarts on failure
& ([scriptblock]::Create((iwr -UseBasicParsing 'https://nms.example.com/collector/install.ps1').Content)) -Token 'col_...'
```

```bash
# Linux (systemd) or macOS (launchd)
curl -fsSL https://nms.example.com/collector/install.sh | sudo bash -s -- --token col_...
# Docker
docker run -d --name snmpathy-collector --restart unless-stopped --network host \
  -e SNMPATHY_COLLECTOR_SERVER=https://nms.example.com -e SNMPATHY_COLLECTOR_TOKEN=col_... \
  snmpathy collector --state-dir /data
# Anything else
snmpathy collector --server https://nms.example.com --token col_...
```

The **Downloads** list on the Collectors page serves the files directly from the main host
at `/collector/download/…`: SNMPathy Collector for Windows and Linux (from the release, or your
own `scripts/build_executable --collector` builds named `SNMPathy-Collector-windows.exe` /
`SNMPathy-Collector-linux`), and the full SNMPathy. A server started from the standalone
executable offers itself for its own OS; put other executables (e.g. `SNMPathy-linux`)
in the `downloads` folder next to the database (or set `downloads_dir`). Without a
prebuilt executable the installers fall back to the Python package the server also
serves (`snmpathy-<version>.tar.gz`, needs Python 3.10+ at the site).

Then set **Monitored from** on devices (or run a scan from the collector). Checks follow
their device's collector unless you choose otherwise: the collector relays everything for its
devices (SNMP polls, pings and other checks, scans) and forwards the results here.

**Failover:** a collector that stops reporting for 90 s (`collector_offline_after`) is marked
offline and an event is logged; this server then polls and checks its devices (and runs its
scans) directly, where it can reach them, until the collector is back and takes over again.
Devices this server cannot reach either show as *unreachable* (not down). A collector that was
never connected is covered the same way. Turn it off per collector (**Failover: on / off** on
its page) to have its devices just shown as unreachable while it is away. Use HTTPS (a reverse proxy) when collectors cross
the internet: the token and SNMP credentials travel over that connection. `--insecure`
and `--ca-file` cover self-signed and private-CA certificates.

### Network map

**Network map** draws devices and the links between them from LLDP and CDP neighbour
tables (collected during SNMP discovery; enable LLDP/CDP on switches and routers).

**Sites.** Each site is a box, and boxes never overlap. A device's site is the first part
of its **Location** (`Trailer 47 / mast` is in site *Trailer 47*); without a Location, its
collector's site; otherwise it sits in the dashed **Unassigned** box. The location a device
reports over SNMP is only offered as a suggestion ("Use 'Trailer 47' from SNMP").

**Layout.** Inside a site, linked devices form a top-down tree (routers and firewalls, then
what hangs off them), and unlinked devices sit in a grid below, grouped by type and name.
**Auto layout** re-arranges everything; a site's **Tidy up** re-arranges just that site.
Drag devices within a site or drag a site by its title; the layout saves itself. Links
between sites run underneath the boxes and come to the front when you select a device.
**Collapse** a site (▸) to a small tile with its device and alert counts.

**Moving devices between sites, without opening them:**

* drag a device onto another site box (Shift-click or Shift-drag to select several first,
  then drag one of them or use **Move to site** in the bar that appears);
* click a device and pick a site (or *New site…*) in its panel;
* click a site's title to rename it, or tick its devices and move them;
* open **Sites & devices** for a searchable list: drag a row onto a site, or tick rows
  and move them.

Every move can be undone from the notification. Moving sets the device's Location to the
site name; renaming a site updates the Location of every device in it (keeping any detail,
e.g. `HQ / rack 2` becomes `Head office / rack 2`). API: `POST /api/map/move` and
`POST /api/map/sites/rename`.

Node rings show status (green up, amber degraded or unreachable, red down); links are
coloured by utilisation from SNMP counters and drawn thicker for faster links. Neighbours
that are not monitored appear dashed, ready to add. Filter by site (or *Unassigned*) or tag,
search, toggle port labels, click a link for details, **Add link** for connections LLDP
cannot see (WAN circuits, unmanaged switches, wireless bridges), and **Set parents…** to
derive parent devices from the topology.

### Network Analyzer (NetFlow / IPFIX / sFlow)

Point flow exporters at the SNMPathy host: **NetFlow v5/v9 → UDP 2055**, **IPFIX → UDP 4739**,
**sFlow → UDP 6343** (any of these ports accepts every format; set a port to 0 to disable it).
Exporters appear automatically under **Network analyzer → Exporters**, where you can name
them, link them to devices, override the sampling rate or disable them. The analyzer shows
total / average / peak traffic, stacked bandwidth by top talkers, applications, protocols,
destinations or exporters, and top-N tables you can click to filter (IP, CIDR, port or
service name, protocol, exporter) or drill into one host. The **Exporter setup guide** on
the page has copy-paste configs for Cisco, Juniper, MikroTik, pfSense / OPNsense, Linux
(softflowd / pmacct) and HPE / Aruba sFlow.

Alert on traffic with a **Traffic (flow) bandwidth** rule (for example filter `dport=443`
or `cidr=10.1.0.0/16 proto=udp`, threshold in bits/s, averaged over a window; add `by=src`
for one alert per talker). The **Traffic** report summarises talkers, applications,
conversations and exporters for any period. Flow records are aggregated per minute and
kept for 14 days (`retention_flow_days`).

### Fusion: several servers on one screen

On the server you want as the "master", open **Fusion → Manage servers** and add each other
SNMPathy server's URL and API token. Every minute it fetches each server's summary and shows
one tactical overview: servers reporting, hosts up / down / unreachable, checks OK /
warning / critical, what is alerting, one merged problems list (each linking into the server
that owns it), and the highest CPU, memory, busiest interfaces and worst availability
across all servers. A server that cannot be reached keeps its last data, marked stale.

### Syslog

Point your devices at the SNMPathy host on port **5514** (UDP or TCP). Port 514 needs
root or Administrator rights; with Docker, map 514 to 5514. Examples:

```text
# Cisco IOS
logging host 192.0.2.10 transport udp port 5514
# Juniper
set system syslog host 192.0.2.10 any any port 5514
# rsyslog (/etc/rsyslog.d/snmpathy.conf)
*.* @@192.0.2.10:5514
```

To test it: `snmpathy send-syslog "hello from the CLI" --severity 3`.

**Other log sources:** Windows Event Logs via NXLog (JSON lines to TCP **5544**, or GELF),
Graylog / Docker `--log-driver gelf` senders (GELF on UDP **12201**, compressed and
chunked), and Fluent Bit / Vector / Filebeat JSON. Extra fields (EventID, user names, …)
become searchable fields. **Logs → Sources** shows what is listening, which hosts are
sending, and copy-paste setup for rsyslog, syslog-ng, journald, NXLog on Windows, network
vendors, Docker, Fluent Bit and Vector.

**Log explorer** (Nagios Log Server / Kibana style): a field sidebar with counts and top
values (click + / − to include or exclude), filter pills, several colour-coded queries on
one histogram, expandable events showing every field, saved searches, CSV export, live
tail and *Create alert* from the current query. Query language:

| Example | Meaning |
|---|---|
| `error`, `"changed state"`, `fail*` | words, phrases, wildcards (full-text) |
| `-x`, `NOT x`, `a OR b`, `(a b)` | exclude, combine, group (operators in capitals) |
| `host:core-sw*`, `host:10.0.0.0/8`, `app:sshd` | host name or source IP (wildcards / CIDR), application |
| `severity:<=warning`, `severity:err`, `facility:local7` | severity / facility by name or number, with comparisons |
| `EventID:4625`, `user.name:bob`, `bytes:>1000`, `field:*` | any structured field (JSON from GELF / NXLog / JSON inputs) |

### Uptime checks

**Uptime checks → Add check**:

| Type | Target | Options |
|---|---|---|
| `icmp` | host / IP | packet count |
| `tcp` | host + port | |
| `http` | URL | method, expected status (`200-399`, `200,204`, `2xx`), keyword present / absent, TLS verification, certificate-expiry warning (days) |
| `dns` | name | expected address |
| `snmp` | host | uses the device's credentials |
| `nagios` | host (`$HOSTADDRESS$`) | plugin name (e.g. `check_disk`) and arguments; exit code 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN; performance data is stored as graphable metrics on the linked device |
| `passive` | source name | no probing: results are submitted to `POST /api/passive` (see below) and the check fails if none arrive within interval × (retries + 1) |

**Nagios plugins** are looked up by name (never by path) in `plugins/` next to the
database/executable and the usual locations (`/usr/lib/nagios/plugins`,
`/usr/local/nagios/libexec`, `C:\Program Files\NSClient++\scripts`, …) or the folders in
`SNMPATHY_PLUGIN_DIRS`. A plugin check assigned to a collector runs on the collector,
like NRPE.

**Passive results** (NRDP / NSCA style), authenticated with the API token:

```bash
curl -X POST https://nms.example.com/api/passive -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"results": [{"host": "backup01", "service": "Nightly backup", "state": 0, "output": "OK - 42 GB | size=42GB"}]}'
```

A check is marked down only after *retries + 1* consecutive failures. While it is failing
it is probed faster. Outages are backdated to the first failure, so the downtime figures
are accurate. Tick **Public** to show a check on `/status`.

ICMP uses raw sockets when the process is allowed to (root or CAP_NET_RAW, which Docker
grants by default), unprivileged ICMP sockets on macOS and suitably configured Linux,
and otherwise falls back to the system `ping` (always used on Windows) and finally to a
TCP probe. `snmpathy ping <host>` shows which mode is in use.

### Alerts and notifications

Default rules are created on first start: device unreachable, check down, high CPU, high
memory, disk almost full, interface saturated, interface errors and critical syslog.
Edit them or add your own under **Alerts → Rules**:

* **metric**: `cpu.avg > 90 for 600s`. Keys accept wildcards (`if.*_util`), instances
  accept globs (`Gi1/0/*`), and rules can be scoped to one device or a device tag.
* **check / device**: alerts when a check is down or a device stops answering SNMP.
* **syslog**: N matching messages per host within a window (search query plus a minimum
  severity).

Add notification channels under **Alerts → Channels** and use **Test** to send a sample
message. A rule with no channels selected notifies every enabled channel. **Maintenance
windows** (for everything, one device or one check) suppress alerts and are excluded from
SLA calculations.

An alert is **pending** while its condition has not held for the rule's time yet, **alerting**
once it has (notifications go out, it counts in the sidebar), and **resolved** when the condition
clears. *Acknowledged* means someone has seen an alerting alert. (The API and webhooks call the
alerting state `firing`.)

### Live updates

Open pages keep themselves current. Every page with the sidebar checks the server every 15
seconds: the **Alerts** and **Collectors** counts update in place and the browser tab shows the
alert count (e.g. `(3) Devices · SNMPathy`). When something starts alerting, a page that is open
announces it with a **pop-up** (with *View alerts*), a **Windows notification** and a short
**sound**, once per alert even with several tabs open.

Status pages (Devices, a device, Alerts, Uptime checks, a check, Collectors, Scans, Maintenance)
also reload themselves every 30 seconds, keeping your scroll position and filter text. A reload
waits while you are typing, have something ticked, have a dialog open or used the page in the
last 10 seconds. Dashboards, the Overview, Fusion, the Network analyzer and Logs update
themselves as before.

The **Live** button at the bottom of the sidebar sets this per browser: the refresh interval
(off, 15 s, 30 s, 1 minute, 5 minutes), which alert notices to use and the alert sound
(Sonar ping, Three beeps, Rising chime or Double knock; ▶ plays it).

**Mute:** the bell button next to it mutes new-alert pop-ups, Windows notifications and sound in
that browser for 15 minutes, 1 hour, 8 hours or until you unmute. Alerts still show in the count
and on the Alerts page, and emails and other channels still go out. On the server, the tray's
**Mute alerts** does the same for the browsers on that computer (the bell there shows
*Muted (tray)*, and its *Unmute* also ends the tray's mute). Browsers allow Windows
notifications only on the server itself (`http://localhost:...`) or over HTTPS, and sound only
after you have clicked on the page; Windows notifications make their own sound.

### Dashboards

The **Overview** page is the **Main HUD** dashboard (Nagios Fusion style): device and check
status donuts, device status by site, the latest state changes with CRITICAL / WARNING / OK
pills, alerts that are alerting, traffic, CPU by device, interfaces, busiest ports and syslog volume.
Click a donut segment or legend row to open exactly those devices or checks. It is an
ordinary dashboard, so you can rearrange or extend it (the old overview is at `/?classic=1`).

**Dashboards** lists the built-in boards (Main HUD, Network Overview, Traffic & Interfaces,
Server & Device Health, Availability, Syslog, Log Analysis) and any you create. On any board:

* pick a time range (15 minutes to 1 year, or a custom range) and an auto-refresh interval
* **Add dashlet** and **Edit layout**: add, remove, reorder, resize or duplicate dashlets;
  each dashlet's **⋯** menu edits, enlarges, duplicates or removes it
* dashlets: status donut (devices, checks, ports or alerts), status bars by site /
  collector / device type / tag, latest state changes, ranked bars (e.g. CPU or memory per
  device, with warning / critical thresholds), group status tile, device & service treemap,
  **Hypermap** (radial map: SNMPathy in the middle, then collectors and devices by parent),
  devices with their service chips, log events over time (one line per query), log field
  top values (donut, bars or table), plus time series, stat, gauge, top-N table, status
  grid, uptime bars, syslog volume / stream / top, alerting now, events and text
* **Kiosk** mode for a wall display, **JSON** to export or import a board, **Duplicate**

**Cluster dashboards (device groups).** *Dashboards → New cluster dashboard* builds a board
for one group of devices, chosen by tag, site and/or a list of devices: cluster status
tile, treemap, hypermap, services donut, key services, memory, CPU, disk, traffic and state
changes. Any dashboard can be limited to a group the same way under its settings (⚙ →
*Device group*); every dashlet on it then shows only those devices. API:
`POST /api/dashboards/cluster` with `name` and `tag` / `site` / `devices`.

**Log Analysis** shows log volume per query (all, errors, failures, warnings), messages by
severity, top hosts, applications and source IPs, failed logins by user and the latest
errors. For web server logs sent as JSON / GELF, add *log field* dashlets on `status`,
`client_ip` or `url` for response codes, top visitors and top URLs.

### Grafana

SNMPathy works as a data source for the Grafana
[JSON data source plugin](https://grafana.com/grafana/plugins/simpod-json-datasource/)
(`simpod-json-datasource`).

* **Docker:** `docker compose --profile grafana up -d`. The plugin, the data source and
  five dashboards (Overview, Device, Traffic & Interfaces, Availability, Syslog) are all
  provisioned for you.
* **Existing Grafana:** install the plugin, add a *JSON* data source with URL
  `http://<snmpathy-host>:8080/grafana` (add the header `X-API-Key: <token>` if you set an
  API token), then import the dashboards from **Settings → Grafana** in SNMPathy or from
  [`deploy/grafana/provisioning/dashboards/json`](deploy/grafana/provisioning/dashboards/json).
  To regenerate the provisioning files, run `snmpathy grafana-export <dir>`.

Query targets: `metric` (payload `key`, `device`, `tag`, `instance`, `agg`, `limit`),
`check` (response time or availability), `syslog` (message counts), `count` (single
values) and the tables `devices`, `checks`, `interfaces`, `alerts`, `syslog_events`,
`events` and `top`. Template variables: `devices`, `tags`, `checks`, `keys`,
`interfaces <device>`, `hosts`.

### Reports

**Reports** offers five reports, each for any time range (a sliding window such as
`24h` / `7d` / `30d`, or a calendar period such as yesterday, last week or last month),
optionally filtered to a device or tag:

| Report | Contents |
|---|---|
| Availability / SLA | uptime % per check vs. an SLA target, downtime, outages, longest outage, MTTR, MTBF, response time, outage list |
| Device health | CPU / memory averages and peaks, fullest disk, ping availability, SNMP response time, reboots, ports down, log errors, flagged issues |
| Bandwidth & 95th percentile | per-interface average / peak / 95th percentile (from 5-minute averages, the burstable-billing method), utilisation, and GB received / sent |
| Syslog summary | volume by severity, top hosts and apps, most frequent warning / error patterns (numbers, IPs and MACs collapsed), per-day counts |
| Alert history | alerts raised by rule and severity, noisiest subjects, mean time to acknowledge and to resolve |

Every report has **CSV** export and a print-friendly layout you can save as PDF. You can
also schedule a report for daily, weekly or monthly delivery: email sends HTML plus a CSV
attachment, Slack / Teams / Discord get a summary, and a webhook receives the JSON.

---

## Configuration

Settings come from built-in defaults, then a YAML file (`--config` or `SNMPATHY_CONFIG`),
then environment variables named `SNMPATHY_<SETTING>`. Run `snmpathy init-config` for a
commented example.

| Setting | Default | |
|---|---|---|
| `database` | `snmpathy.db` | SQLite file |
| `http_host` / `http_port` | `0.0.0.0` / `8080` | web UI, API and Grafana endpoint |
| `api_token` | *(empty)* | when set, the UI asks for it at login and the API requires `Authorization: Bearer <token>` or `X-API-Key` |
| `public_url` | *(empty)* | external URL used for links in notifications and reports |
| `syslog_host` / `syslog_udp_port` / `syslog_tcp_port` | `0.0.0.0` / `5514` / `5514` | `0` disables a listener |
| `default_poll_interval` | `300` | seconds between SNMP polls (per device override) |
| `default_check_interval` | `60` | seconds between checks (per check override) |
| `poller_concurrency` | `64` | simultaneous polls and checks |
| `snmp_timeout` / `snmp_retries` | `2.0` / `1` | |
| `retention_raw_days` | `7` | raw samples; 5-minute rollups kept 35 days, hourly rollups for `retention_rollup_days` |
| `retention_rollup_days` | `400` | |
| `retention_syslog_days` | `30` | |
| `retention_heartbeat_days` | `90` | check results |
| `alert_eval_interval` | `30` | seconds (state changes also trigger an immediate evaluation) |
| `smtp_host`, `smtp_port`, `smtp_user`, `smtp_password`, `smtp_from`, `smtp_starttls` | | defaults for email channels |

The CLI flags `--db`, `--host`, `--port`, `--syslog-udp`, `--syslog-tcp`, `--token`,
`--no-syslog` and `--no-poller` override the file.

## Updating

Right-click the tray icon and choose **Update SNMPathy**. It downloads the latest release from
GitHub (built and published by CI for every change to `main`), so **nothing else needs to be
installed**: no Python, no Git, no build. A small window shows the progress (checking,
downloading, checking the new version starts, restarting) with the full log under **Show
details**. **Run in background** hides the window and lets the update finish on its own; after a
successful update the window closes itself after 5 seconds.

**Automatic updates at start:** each time SNMPathy starts in the tray it checks for a newer
release about 30 seconds later and, if there is one, updates straight away (the same progress
window, then SNMPathy restarts on the new version). Turn it off under **Server admin → Updates**
(*Update automatically when SNMPathy starts*) or in the tray's **Server admin** menu (*Update
automatically at start*). While SNMPathy keeps running it still checks every few hours and only
says when a new version is available. If an update to a version did not go through, SNMPathy
waits 6 hours before trying that version again at start.

* The download is checked against the release (size and SHA-256) and must start and report the
  new version before anything is replaced.
* The running SNMPathy is closed, the new executable takes its place and SNMPathy starts again
  in the tray. The previous executable is kept as `SNMPathy.old.exe` while the update finishes and
  removed by the new version a few seconds later; if the swap fails it is put back. Your database
  and settings are not touched.
* If anything fails, the window says why and SNMPathy keeps running the version it had.
* The tray looks for a new release every 6 hours; when there is one it shows a notification and
  the menu item reads **Update SNMPathy (0.7.5 available)**.

From a prompt: `SNMPathy.exe self-update` (`--check` only reports, `--force` reinstalls the
latest release, `--no-restart` leaves it stopped).

### Updating a source checkout

Running from a checkout (`snmpathy tray` from Python), or to build the executable yourself,
`scripts\update.cmd` (`scripts/update.sh` on macOS / Linux) pulls `main`, rebuilds and restarts:

1. fetches the latest `main` and fast-forwards your source folder (it refuses, and changes
   nothing, if you have local edits),
2. stops when nothing changed and the installed executable is already that build,
3. closes the running SNMPathy, rebuilds, copies the new executable into place, and
4. starts it again in the tray.

`scripts\update.cmd --schedule` checks every night at 03:17 (a scheduled task, or cron on
macOS / Linux) and only rebuilds when something new was merged; it logs to `build/update.log`.
`--unschedule` removes it. This needs Python 3 and Git.

## Running in the system tray

Double-clicking the executable (and autostart at login, and the restart after an update) runs
SNMPathy in the **system tray** instead of a console window. The icon turns red when a device
or check is down; its tooltip and menu show the current status. Right-click for **Open
SNMPathy**, **Server admin** (it expands: **Start at login**, **Firewall** to open SNMPathy's
ports or remove its rules, **Update SNMPathy**, the web UI's **Server admin page**, **Open data
folder** and **View log**, `snmpathy.log` next to the executable) and **Quit SNMPathy**. `snmpathy tray` does the same
from a Python install (`pip install .[tray]`). On a Linux machine without a desktop, or when
started from a terminal with `serve`, SNMPathy runs in the console as before.

## Server admin

Settings that manage the computer SNMPathy runs on, rather than what it monitors, are on the
**Server admin** page (left menu, under Configure): system information, **Updates** (check,
and for the executable *Update now*), **Startup**, **Firewall**, the **Database** (sizes,
retention), **Configuration backup** (export / import) and the settings in effect. **Settings**
keeps device tagging, Grafana and the API. The same server actions are in the tray icon under
**Server admin**.

Browsers on other computers need a **passcode** for Server admin, set on the server itself: in
the tray choose **Server admin → Server admin config** (it opens the page in the server's
browser, already unlocked) and use **Web access → Set passcode**, or run
`snmpathy admin-passcode set` there. Until a passcode is set, Server admin only works on the
server. An unlocked browser locks again after 15 minutes without Server admin being used (each
Server admin page or action starts the time again; choose 5 minutes to 12 hours under **Web
access** on the server; the page shows the time left; **Lock now** ends it), five wrong passcodes lock
that address out for 10 minutes, and changing or removing the passcode signs every browser out.
Scripts can use the API token in an `Authorization: Bearer` or `X-API-Key` header instead.
Requests that arrive through a reverse proxy are never treated as coming from the server.
Browsers that cannot use Server admin do not see it in the menu; to unlock it from another
computer, click the version number at the bottom of the sidebar.

**Edit passcode** (view-only users): a second, separate passcode, set in **Server admin → Edit
passcode** (or `snmpathy edit-passcode set`). While it is set, browsers on other computers are
**view only**: they see every page, dashboard and report, but any change (adding or editing
devices, checks, alerts, dashboards, scans, settings...) asks for the edit passcode first. The
top bar shows **View only** with **Unlock editing**; unlocking lasts 12 hours (**Lock editing**
ends it) and the change that asked for it then goes through. The server itself, browsers that
unlocked Server admin and API clients with the API token in a header can always edit. It must
differ from the Server admin passcode; wrong guesses count toward the same 5-in-10-minutes
lockout.

**Web port**: SNMPathy's web UI uses port 8080 (`http_port`). If another program already uses
it when SNMPathy starts in the tray, SNMPathy takes the next free port (8081, 8082, …), saves it
in `snmpathy.yaml` and shows a notification; the tray's **Server admin** menu shows the port in
use. To choose one yourself: **Server admin → Web port → Save and restart**.

## Open the firewall for syslog

**Server admin → Firewall** in the web UI (or the tray's **Server admin → Firewall**):
tick what to open (**Syslog** by default; also *Web UI and API*,
*GELF / JSON log inputs*, *NetFlow / IPFIX / sFlow*) and click **Add firewall rules**
(**Remove** takes them out again). The table shows which ports are already open. From the
command line: `snmpathy firewall status`, `snmpathy firewall add --include syslog,flows`,
`snmpathy firewall remove`.

| OS | What it does |
|---|---|
| Windows | inbound allow rules in Windows Defender Firewall (`netsh`, named `SNMPathy …`, all profiles). Needs Administrator: if SNMPathy is not elevated, a UAC prompt appears on the SNMPathy computer |
| Linux | firewalld (`--permanent --add-port`, then reload) or ufw (`ufw allow`), as root or through password-less `sudo`; otherwise the exact commands are shown to paste into a terminal. Without firewalld / ufw, iptables commands are shown |
| macOS | the application firewall is per app: SNMPathy (or its Python) is added and unblocked with `socketfilterfw` |
| Docker | not needed: publish the ports (the Compose file maps 514 → 5514) |

## Start automatically at login

**Server admin → Startup → Start SNMPathy automatically when I log in**, or the tray's
**Server admin → Start at login** (or
`snmpathy autostart on` / `off` / `status`). No admin rights are needed; it uses the
normal per-user mechanism of each OS:

| OS | What it creates |
|---|---|
| Windows | `HKCU\…\CurrentVersion\Run\SNMPathy`, launching through a small VBScript so no console window appears |
| macOS | `~/Library/LaunchAgents/com.snmpathy.autostart.plist` (logs in `~/Library/Logs/SNMPathy.log`) |
| Linux | a systemd user service (`~/.config/systemd/user/snmpathy.service`), or `~/.config/autostart/snmpathy.desktop` without systemd |

The autostarted server uses the same executable / Python, configuration file and database
as the one you enabled it from, and does not open a browser. For a machine that should
monitor without anyone logged in, use a service (below) instead. In Docker, use the
container restart policy.

## Running as a service

| Platform | How |
|---|---|
| Linux (systemd) | [`deploy/systemd/snmpathy.service`](deploy/systemd/snmpathy.service) |
| macOS (launchd) | [`deploy/macos/com.snmpathy.agent.plist`](deploy/macos/com.snmpathy.agent.plist) |
| Windows | [`deploy/windows/install-service.ps1`](deploy/windows/install-service.ps1) (NSSM or a scheduled task) |
| Docker | [`Dockerfile`](Dockerfile), [`docker-compose.yml`](docker-compose.yml) |

## Backup, restore and moving to another server

**Full backup:** *Server admin → Backup and restore → Download full backup* (or
`snmpathy backup [file.zip]`) writes one zip with everything: devices, checks, history,
dashboards, alerts, collectors and their tokens, Fusion servers, passcodes and settings. It is made
while SNMPathy keeps running.

**Restore:** on the other SNMPathy (for example a new Proxmox VM), *Server admin → Backup and
restore → Restore this backup*. SNMPathy checks the file, restarts and restores it before it
starts again; its current database is kept as `snmpathy.db.before-restore`. The backup's settings
are used except this computer's own `database`, `http_host`, `http_port` and `downloads_dir`. A
backup from a newer SNMPathy is refused (update first). From the command line, with SNMPathy
stopped: `snmpathy restore file.zip`. Running as a plain `snmpathy serve`, SNMPathy exits with code
75 to restart; the systemd unit and Docker start it again (otherwise start it yourself).

**Moving the main server:** collectors follow it on their own.

1. On the old server: *Collectors → Move collectors to a new server* → the new server's address.
2. Download a full backup on the old server and restore it on the new one.
3. Each collector switches as soon as the new server answers and accepts its token (within a few
   minutes) and remembers the new address. Collectors need 0.7.23 or later; they update to their
   server's version automatically, so update the old server first and give them a few minutes.

**Configuration only:** devices, checks, alert rules and channels, without history, can be
exported with `snmpathy export config.json` and merged into another SNMPathy with
`snmpathy import config.json` (or under *Configuration only* in the same card).

## API

Interactive docs are at `/docs`. Some examples:

```bash
curl localhost:8080/api/status
curl -X POST localhost:8080/api/devices -H 'Content-Type: application/json' \
     -d '{"name":"edge1","hostname":"10.0.0.9","snmp_community":"public","tags":["wan"]}'
curl 'localhost:8080/api/syslog?q=%22link%20down%22&severity=4&range=24h'
curl 'localhost:8080/api/reports/bandwidth?range=last_month&format=csv' -o bandwidth.csv
curl -X POST 'localhost:8080/api/query?range=7d' -H 'Content-Type: application/json' \
     -d '{"key":"if.in_bps","device":"core-sw01","limit":5}'
```

## Architecture

Everything runs as one asyncio process: FastAPI serves the UI and API, and background tasks
handle SNMP polling, checks, the syslog listeners, alert evaluation, rollups, retention and
scheduled reports. All data is stored in one SQLite database in WAL mode. For the full
design, data model and requirements, see
[`docs/ARCHITECTURE_AND_REQUIREMENTS.md`](docs/ARCHITECTURE_AND_REQUIREMENTS.md).

```
snmpathy/
  app.py          FastAPI app factory, auth
  api.py          REST API            web/        UI pages, templates, JS/CSS
  monitor.py      scheduler           grafana.py  Grafana JSON data source + dashboards
  snmp/           client, discovery, poller
  checks/         ping/TCP/HTTP/DNS/SNMP probes, state machine
  syslog/         parser, UDP/TCP server, search
  alerting/       rule engine, notification channels
  dashboards.py   panel queries       reporting.py / scheduled.py  reports
  storage.py      rollups, retention  db.py       schema
```

## Development

```bash
pip install -e '.[dev]'
pytest
snmpathy demo --log-level debug
```

CI runs the test suite on Linux and Windows with Python 3.10 to 3.13, builds the Windows and Linux
executables and the Docker image (macOS is not tested or built for now).

## License

MIT
