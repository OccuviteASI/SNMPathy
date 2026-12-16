# Changelog

The running version is shown at the bottom of the sidebar, on **Settings**, and by
`snmpathy version`. Executables built with `scripts/build_executable` also show the git
commit and build date, e.g. `0.5.0 (build 5c25a54, 2026-11-12)`.

## 0.7.25
- **The Linux executables run on any 64-bit PC CPU.** 0.7.24's `SNMPathy-linux` and
  `SNMPathy-Collector-linux` needed a CPU with AVX2 and stopped at once ("illegal instruction") on
  others, including Proxmox VMs with the default CPU type (`x86-64-v2-AES`). They are now built
  with Debian 12's Python, made for any x86-64 CPU, and CI checks it. They now also run on Debian
  12 (glibc 2.36; before, glibc 2.39 was needed). Windows is unchanged.
- **The Proxmox ISO can be built by GitHub:** *Actions → ISO → Run workflow* keeps the ISO as a
  download for 7 days, for a Proxmox host that cannot reach GitHub or Ubuntu itself.

## 0.7.24
- **SNMPathy ISO for Proxmox.** `scripts/iso/build-iso.sh`, run once on the Proxmox host, builds an
  Ubuntu 26.04 LTS Server ISO with SNMPathy into the host's ISO storage (the newest Ubuntu point
  release, checked against Ubuntu's checksums, and the latest SNMPathy release). Its boot menu
  installs an **SNMPathy server** or an **SNMPathy collector** (BIOS or UEFI): the installer asks
  for network, hostname, user and password, the rest is automatic, and the console and SSH login
  show the address and next steps. Installed systems update SNMPathy from GitHub on their own
  (`snmpathy-update.timer`, 5 minutes after boot and daily).
- `scripts/iso/install-snmpathy.sh --role server|collector` sets up the same services on any
  Ubuntu machine: `snmpathy.service` (own user, ping and port 514 permissions, restarts itself
  after a restore), the `snmpathy` command (`sudo snmpathy admin-passcode set`), firewall rules,
  and for collectors `snmpathy-pair '<setup code>'`.
- SNMPathy Collector: `pair <setup code> [--server URL] [--config FILE]` sets it up without a
  window.

## 0.7.23
- **Full backup and restore.** *Server admin → Backup and restore* downloads one zip with
  everything (devices, checks, history, dashboards, alerts, collectors, Fusion servers, passcodes,
  settings), made while SNMPathy runs, and restores such a zip on this or another SNMPathy: it is
  checked, SNMPathy restarts and restores it, the previous database is kept as
  `snmpathy.db.before-restore`, and this computer's own database location, address and port are
  kept. Also `snmpathy backup` and `snmpathy restore`.
- **Move collectors to a new server.** *Collectors → Move collectors to a new server* tells every
  collector the new server's address; each switches once that server (restored from this one's
  backup) accepts it, and remembers it. For moving the main SNMPathy, e.g. onto Proxmox.
- A plain `snmpathy serve` exits with code 75 when it needs a restart (after a restore); the
  systemd unit now restarts on it.

## 0.7.22
- **No `SNMPathy.old.exe` left behind after an update.** The new version tried to delete the
  previous one only once, the moment it started, while the update window (running from the old
  file) still held it, so it stayed until the next start. It now keeps trying for a few minutes
  and also removes older `SNMPathy.old-<number>.exe` leftovers. The same applies to SNMPathy
  Collector. `update-attempt.json` is removed once the update it records has gone through.

## 0.7.21
- **Purple.** The SNMPathy icon (tray, SNMPathy Collector's tray, browser tab, sidebar and login
  logo, update and setup windows) is now purple `#6B46C1` instead of blue, and so is the web UI's
  accent: links, buttons, the selected menu item, tabs, filters, focus rings and the report email
  header. Dark mode uses a lighter purple for text (`#A283F0`) and a slightly deeper one for
  buttons, so both stay easy to read. Charts and status colours are unchanged.

## 0.7.20
- **Updates at start.** When SNMPathy starts in the tray it checks for a newer release about 30
  seconds later and installs it straight away (progress window, then it restarts on the new
  version). On by default; turn it off in **Server admin → Updates** or the tray's **Server
  admin** menu (*Update automatically at start*). The checks every few hours while it runs still
  only say that a new version is available. An update to a version that did not go through is
  not retried at start for 6 hours.

## 0.7.19
- Alerts now read **alerting** instead of *firing* everywhere you see them: the Alerts page
  ("alerting", *Alerting from*), device pages and dashboards (*Alerting now*), Fusion, the
  Overview, reports (*Still alerting*, *Alerts raised*), the tray ("3 alerting") and the docs.
  Saved dashboard panels titled "Firing alerts" are renamed "Alerting now" once. The API,
  webhooks and Grafana keep the name `firing`, so scripts and integrations are unchanged.

## 0.7.18
- **Mute new alerts.** A bell button in the sidebar mutes new-alert pop-ups, Windows notifications
  and sound in that browser for 15 minutes, 1 hour, 8 hours or until unmuted (it shows the time
  left). Alerts are still counted and listed, and emails and other channels still go out.
- The tray's right-click menu has **Mute alerts** with the same choices and *Unmute*; it quiets
  the browsers on the server computer (their bell shows *Muted (tray)*). Other computers'
  browsers are not affected.

## 0.7.17
- **New alert sounds.** The two-note alert chime is replaced by a choice of four sounds in the
  **Live** menu: *Sonar ping* (the default, a rising sweep with an echo), *Three beeps*, *Rising
  chime* and *Double knock*. Choosing one plays it, ▶ plays it again, and each browser remembers
  its choice.

## 0.7.16
- **Collector setup codes no longer point at localhost.** A collector added from a browser on the
  server itself (the tray opens `http://localhost:8080`) got a setup code and install commands
  with `localhost`, which the site computer cannot use. They now use the server's network
  address. The *Set up the collector* dialog shows the address with suggestions (network address,
  computer name) and updates the code and commands when you change it; `public_url` still wins.
  Fusion uses the same address.
- SNMPathy Collector's setup window has a **Server address** field, filled in from the setup code
  and editable, so an existing code can be used with the right address. A localhost address that
  cannot be reached explains what to enter.

## 0.7.15
- **Live updates.** Open pages keep the sidebar's Alerts and Collectors counts current and show
  the alert count in the browser tab. A new alert is announced on open pages with a pop-up
  (*View alerts*), a Windows notification and a sound, once per alert across tabs.
- Devices, device pages, Alerts, Uptime checks, check pages, Collectors, Scans and Maintenance
  **reload themselves every 30 seconds**, keeping the scroll position and filter text, and wait
  while you are typing, have something ticked, have a dialog open or are using the page.
- The **Live** button at the bottom of the sidebar sets this per browser: refresh interval
  (off / 15 s / 30 s / 1 min / 5 min), pop-ups, Windows notifications (asks the browser's
  permission; browsers allow these only on `localhost` or over HTTPS) and sound.

## 0.7.14
- **Scans update live**: the Scans list now follows running scans (addresses scanned so far and a
  progress bar) and shows the final counts when they finish, without reloading the page.
- **Found and Added describe the latest run**: *Found* is the hosts that answered and are not
  devices yet (with how many answered in all), *Added* is the devices that run added (with the
  total over all runs underneath). A rescan with nothing new shows 0 and 0. Each scan's page
  shows the same.
- **Westermo** devices are tagged *Westermo*: SNMPathy now knows Westermo's SNMP enterprise number
  (16177) and recognises *Westermo* / *WeOS* in device descriptions. Devices added earlier are
  renamed from "Enterprise 16177" and tagged on the next tagging run (2 minutes after start, or
  *Apply brand tags* in Settings).

## 0.7.13
- **Collectors update themselves** to their server's version. When the server is newer, a
  collector (SNMPathy Collector, or SNMPathy run as a collector, from 0.7.13 on) downloads the
  matching build from the server within a few minutes, checks that it starts, swaps it in and
  restarts (results not sent yet are kept). It works for the tray app and for collectors installed
  as a service. The server keeps the builds it fetches from the release per version. The
  Collectors page marks collectors older than the server. Turn it off with `auto_update: false` in
  the collector's `collector.yaml`.
- **Server admin locks again by itself**: a browser unlocked with the passcode locks after 15
  minutes without Server admin being used (each Server admin page or action starts the time
  again; other pages do not). The page shows the time left and switches to the locked page when
  it runs out. Choose 5 minutes to 12 hours under **Server admin → Web access** on the server.
- Fixed **Update SNMPathy** ending with "UPDATE FAILED: Error -3 while decompressing data:
  incorrect header check" at *Starting SNMPathy…* (updates from 0.7.11 and 0.7.12). The new
  version had been installed, but the updater loaded part of its own code from the executable
  after replacing it. It now loads everything before the swap, and if restarting ever fails it
  says the update worked and where to start SNMPathy from. The same applies to SNMPathy Collector.

## 0.7.12
- **Server admin is hidden** from browsers that cannot use it: on other computers the menu item
  and the Settings card appear only after Server admin is unlocked with its passcode. The version
  number at the bottom of the sidebar still leads to the unlock page. The server itself always
  shows it.

## 0.7.11
- **Server admin**: a new page (left menu, under Configure) for managing the computer SNMPathy
  runs on: system information, **Updates** (check; *Update now* on the executable), **Startup**,
  **Firewall**, **Database**, **Configuration backup** and the settings in effect. **Settings**
  keeps device tagging, Grafana and the API.
- The tray's menu has a **Server admin** item that expands: **Start at login**, **Firewall**
  (open SNMPathy's ports per group or all of them, or remove its rules), **Update SNMPathy**,
  the **Server admin page**, **Open data folder** and **View log**.
- **Server admin passcode.** Browsers on other computers need a passcode for Server admin
  (and its actions: startup, firewall, updates, configuration export / import). The passcode
  can only be set on the server itself: the tray's new **Server admin config** item opens the
  page there, unlocked, with a *Web access* card to set, change or remove it (or run
  `snmpathy admin-passcode set`). Without a passcode, Server admin works only on the server.
  Unlocking lasts 12 hours (*Lock now* ends it); 5 wrong passcodes lock that address out for
  10 minutes; API clients can use the API token in a header.
- **Edit passcode** (separate from the Server admin passcode): set it in **Server admin → Edit
  passcode** (or `snmpathy edit-passcode set`) and browsers on other computers become **view
  only**: they can look at everything, but changing anything asks for the edit passcode
  (*Unlock editing* in the top bar, 12 hours; the change then goes through). The server itself,
  unlocked Server admin and the API token in a header can always edit.
- The left menu no longer shows counts next to **Devices** and **Uptime checks**.
- **Collector failover.** Devices, checks and scans assigned to a collector run on that collector
  (it relays them and forwards the results). While it is offline (or before it ever connects)
  this server polls, checks and scans them directly where it can reach them, and hands them
  back when the collector reconnects; events record both. Devices it cannot reach either are
  *unreachable*. A **Failover: on / off** button on each collector's page turns it off.
- **Web port.** If the web UI's port (8080) is taken by another program when SNMPathy starts
  in the tray, it moves to the next free port, saves it in `snmpathy.yaml` and says so in a
  notification. Change it by hand in **Server admin → Web port** (*Save and restart*); the tray's
  Server admin menu shows the port in use.
- **SNMPathy Collector**, a separate small app for site computers (no web UI, database or
  dashboards), is what the Collectors page now hands out. **Add collector** shows its download
  buttons (Windows, Linux) and a **setup code**; run it on the site computer and paste the code.
  The setup window asks whether the computer becomes a **Collector** (runs in the tray with a
  status icon, *Start at login*, *Update SNMPathy Collector*, *Change setup…* and *View log*) or
  a **Full SNMPathy server**: it downloads the full SNMPathy from your server, starts it on a free
  port, optionally opens the firewall for it, and adds it to your server's **Fusion** dashboard
  in place of the collector. The one-line install commands still work and now install
  SNMPathy Collector as the service. Releases carry `SNMPathy-Collector-windows.exe` and
  `SNMPathy-Collector-linux`; the server fetches them from the release the first time they are
  downloaded and keeps them in its downloads folder.

## 0.7.10
- CI no longer tests or builds for macOS (Windows, Linux and Docker only); releases carry the
  Windows and Linux executables.
- **SNMP filter on the Devices page:** Responding / Not responding / Not polled yet / SNMP off,
  with counts; it combines with the status and tag filters.

## 0.7.9
- **Status filter on the Devices page:** All / Online / Offline / Unreachable / Degraded / Unknown /
  Disabled, with counts; it combines with the tag filter.
- **Acknowledge all** on the Alerts page acknowledges every firing alert at once.
- The **Alerts** count in the sidebar shows only firing alerts nobody has acknowledged yet.
- Network scans no longer tag every device they add **discovered**. On the first start of this
  version the tag is removed from the devices that have it and from the scans' saved tags (your
  other tags stay); a scan's *Tags* field now starts empty.

## 0.7.8
- **Scans no longer bog everything down.** Every SNMP attempt in a scan used to create its own
  SNMP engine (~60 ms of CPU each, on the thread that serves the web UI): a /24 with a few
  communities froze the website for seconds at a time. Scans now share one engine: the same
  254-address scan uses 4 s of CPU instead of 95 s, finishes in 37 s instead of 128 s, and
  pages keep loading during it.
- **Windows pings no longer start a `ping.exe` per address.** They use the Windows ICMP API
  (no Administrator rights needed); where `ping` processes are still used, at most 16 run at once.
- The ARP table is read less often during a scan, and once more after it.
- **"Devices added" is the total over all runs** of a scan, with the latest run's count under it.

## 0.7.7
- **Devices on other subnets / VLANs get their MAC address, maker and brand tag.** SNMPathy
  reads the ARP table of every router it polls over SNMP (UniFi gateway, pfSense, OPNsense,
  MikroTik, EdgeRouter, Cisco, ...) every 10 minutes, after each network scan and with *Tag
  existing devices now*. Before, MACs came only from this computer's own subnet. The device page
  shows which router a MAC came from; Settings > Device tagging shows how many entries were read.

## 0.7.6
- **Fixed: the website did not start after updating to 0.7.5** (tray status *No module named
  _sqlite3*). When SNMPathy restarted itself (to close its console window, or after an update)
  the new copy reused the old copy's temporary files, which disappear when the old copy exits.
  Every restart now gets a clean start. CI now checks that a restarted copy keeps working and
  that the executable's web UI starts.
- The updater on Linux recognises a running SNMPathy however it was started.

## 0.7.5
- **More devices get a brand tag, and their model.**
  - Scans ask each device who made it: **Ubiquiti discovery** (model such as `U6-Lite`, firmware,
    name) and **UPnP** (manufacturer and model of routers, TVs, speakers, printers, NAS).
    Existing devices without SNMP are asked once a day and by *Tag existing devices now*.
  - MAC makers come from **Wireshark's maker list**, downloaded weekly into the data folder
    (*Settings → Device tagging → Refresh maker list*). It is far more current than the bundled
    list (e.g. 48 Ubiquiti prefixes instead of 30) and includes the MA-M / MA-S blocks.
  - **Every known maker becomes a tag**, not only ~70 well-known brands: `Espressif`, `Tuya`,
    `Bilian`, ... (randomised phone MACs still get none).
- **No console window** when SNMPathy.exe is double-clicked on Windows 11: it restarts itself in
  the background so the Windows Terminal tab closes (hiding the window did not work there).

## 0.7.4
- **Updating needs nothing installed.** CI now publishes the Windows, macOS and Linux executables
  as a GitHub release for every change to `main`, and the tray's **Update SNMPathy** downloads
  the latest one and swaps it in: no Python, Git or local build. The download is checked (size,
  SHA-256, and that it starts) before the running SNMPathy is replaced, and the old executable
  is put back if the swap fails. The tray checks for a new release every 6 hours and says when
  one is available. `SNMPathy.exe self-update [--check]` does the same from a prompt.
- New computers: download `SNMPathy-windows.exe` from the latest release instead of building it.

## 0.7.3
- **Brand tags without SNMP.** Network scans read the MAC address of every host that answers
  (from the ARP table) and look up its maker, so home and small-office gear that has SNMP
  off (Ubiquiti, TP-Link, Netgear, eero, printers, cameras, ...) is tagged too. Existing
  devices on the local network pick up their MAC at startup, every 10 minutes and with
  **Settings → Device tagging → Tag existing devices now**. The MAC and its maker show on the
  device page and in scan results.
- **Scans always try the `public` community** (after the ones you list) and add the hosts
  that answer it as devices, even when *Add automatically* is *No* (a per-scan checkbox
  turns this off).
- **Several communities and SNMPv3 logins per scan.** The scan form lists each community in its
  own box and each SNMPv3 user (with its own protocols, passphrases and context) in its own row:
  **+ Add community** / **+ Add SNMPv3 user**, × to remove. They are tried in order and the one
  that answers is saved on the device.
- **Edit a network scan** after creating it (targets, credentials, schedule, adding rules):
  **Edit** on the scan list and the scan page, with **Save & run now**.
- **Updating a copy on another computer works.** A copy that came from another computer (for
  example a synced OneDrive Desktop) opened a console saying *The system cannot find the path
  specified*. The tray now finds the source folder, or downloads it once with Git into
  `%LOCALAPPDATA%\SNMPathy\source`, and uses the Python it finds on this computer. If Python
  or Git is missing, it says so instead of failing.
- Form fields side by side line up: a hint such as *optional* sits on the label line instead
  of pushing that field's box down (every page).

## 0.7.2
- **Sort any table by clicking a column heading** (again to reverse), on every page and in
  dashboards. Understands units (Gbps / MiB / % / ms), "5m ago" times, dates, IP addresses
  and status (problems first); blanks stay last; the choice is remembered per page and
  survives refreshes.

## 0.7.1
- The update window closes itself 5 seconds after a successful update (the button counts
  down; failures stay open, and opening the details stops the countdown).
- Dropdown lists are readable in dark mode (the dashboard switcher showed light text on a
  white list on Windows).

## 0.7.0
- **Nagios-style dashboards.** New dashlets: status donuts (devices, checks, ports, alerts),
  status bars by site / collector / device type / tag, latest state changes with
  CRITICAL / WARNING / OK pills, ranked bars with thresholds, group status tile, device &
  service treemap, Hypermap (radial map), devices with service chips, log events per query
  and log field top values. Compact dashlet chrome with a ⋯ menu.
- **Overview is now the Main HUD** dashboard (editable; the old page is at `/?classic=1`).
  Donut segments open the matching devices or checks (`/devices?state=…`, `/checks?state=…`).
- **Cluster dashboards**: limit any dashboard to a group of devices (tag, site and/or device
  list), or create one from *New cluster dashboard*.
- **Log Analysis** built-in dashboard.

## 0.6.3
- **Network map redesign.** Sites are boxes that never overlap; devices inside a site are
  arranged as a tree by their links, with unlinked devices in a grid by type and name.
  Devices with no site are in a separate, dashed **Unassigned** box instead of floating
  over other sites. Sites can be collapsed, dragged, renamed and tidied; changes animate
  and the layout saves itself.
- **Move devices to a site from the map**: drag them onto a site, multi-select with
  Shift, use the device or site panel, or the new **Sites & devices** list; every move can
  be undone.
- A device's site now comes from its Location first, then its collector's site. The
  location reported over SNMP is only a suggestion (it used to place devices in sites).
  Saved map layouts from earlier versions are reset once.

## 0.6.2
- **Brand tags**: devices are tagged with their brand (Cisco, Ubiquiti, Rajant, Tachyon,
  Synology, ...) when discovery or a network scan detects it; existing devices are tagged at
  startup. A brand tag you remove is not added back. On/off and "Tag existing devices now"
  under Settings > Device tagging.

## 0.6.1
- **Update from the tray shows a progress window** instead of a command prompt: current step,
  progress bar, full log under "Show details", and the actual error when an update fails.
  "Run in background" hides it while the update finishes.
- Only one update runs at a time (tray, double-click and the nightly scheduled update).
- Builds no longer print setuptools `project.license` deprecation warnings.

## 0.6.0
- Runs in the **system tray** when started by double-click, at login or after an update: no
  console window. Tray menu: Open SNMPathy, live status (red marker when something is down),
  Start at login, Update SNMPathy, Open data folder, View log, Quit. Log in `snmpathy.log`.
- **One-click updates**: `scripts\update.cmd` (or "Update SNMPathy" next to the executable, or
  the tray menu) pulls the latest code, rebuilds, and restarts SNMPathy; does nothing when
  already current. `update.cmd --schedule` checks for updates every night automatically.
- Ubiquiti private-MIB support, detected automatically:
  - **airMAX** (LiteBeam, NanoStation, PowerBeam, Rocket, Prism…): model / firmware, frequency,
    TX power, signal, noise, CCQ, rates, airMAX quality / capacity / airtime, temperature, memory,
    and per-station signal, CCQ, capacity, rates, latency, distance and traffic.
  - **UniFi** APs: model / firmware, clients per SSID and band, CCQ, traffic, channel and TX
    power, channel utilisation per radio.
  - **UISP / airFiber**: airFiber classic (capacity, local / remote RX power per chain,
    temperatures, link state), LTU and airFiber 5XHD, airFiber 60 / Wave (per-station RSSI,
    SNR, MCS, capacity, traffic, distance); EdgeRouter / UFiber / UISP Fiber OLT / EdgePower
    (identity, temperatures, fans, PoE output); EdgeSwitch and FASTPATH UniFi switches
    (identity, CPU, memory, temperatures, fans, PSUs).
  - Wireless stations and links appear on the network map.
- Standard POWER-ETHERNET-MIB PoE budget / consumption for any switch.

## 0.5.0
- Settings → Startup: start SNMPathy automatically at login (Windows, macOS, Linux).
- Settings → Firewall: add inbound firewall rules for syslog (and optionally the web UI,
  log inputs and flow ports).
- Rajant BreadCrumb and Tachyon TNA-30x private-MIB metrics; Tachyon peers on the map.
- Version and build stamp shown in the UI.

## 0.4.0
- Online / offline rules combining ping, SNMP and checks (degraded, unreachable, parents).
- Network scanning with auto-add; remote collectors with downloads and install scripts.
- Network map (LLDP / CDP), Fusion multi-server dashboard, Network Analyzer
  (NetFlow / IPFIX / sFlow), Log Server-style explorer with GELF / JSON / NXLog inputs.
- Nagios plugin and passive checks; bulk SNMP editing.

## 0.2.0
- Standalone executables and the build script that stores them in the Claude folder.

## 0.1.0
- SNMP polling, syslog, uptime checks, alerting, dashboards, Grafana integration, reports.
