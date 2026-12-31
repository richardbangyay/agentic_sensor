# AegisIQ Sensor

The program that puts a Windows computer under AegisIQ monitoring, and the **Add a device** page that installs it with a
one-time code. Built by Ascend Aegis.

- **The sensor** is the open-source Wazuh agent, Microsoft's Sysmon and our response scripts. The installer downloads the
  first two from their makers and checks their digital signatures. Windows lists the sensor as "Wazuh Agent".
- **Add a device** is a small web service that runs on the same server as Wazuh. An administrator clicks a button, opens
  the address it shows on the laptop, and pastes one line. No password leaves the server.

The other half, which reads the alerts, runs the AI agents and lets a person approve responses, is
[agentic_soc](https://github.com/richardbangyay/agentic_soc). Both work with the same Wazuh 4.14 server.

Use it only on test laptops you own, with no personal, company or customer data on them. It is a proof of concept, and the
installer is not a signed program yet.

## Try the page in 2 minutes (no Wazuh needed)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
AEGIS_DEMO=1 AEGIS_SENSOR_ADMINS=admin:pick-a-password aegis-sensor   # http://127.0.0.1:8090
```

## Set it up with a Wazuh server

**On an Azure lab made with agentic_soc**, one command there does all of this: `deploy/azure/deploy-lab.sh --lab laptop laptop open`.
Otherwise:

On the server that runs Wazuh 4.14 in Docker, in this folder:

1. Load the monitoring settings for laptops. Without this group, no laptop can be added:
   `AEGIS_WAZUH_STACK=/path/to/wazuh-docker/single-node ./deploy/wazuh/windows-group.sh load`
2. `cp .env.example .env`, then set `AEGIS_SENSOR_ADMINS` and `WAZUH_API_PASSWORD` in it. Wazuh's API makes its
   own certificate, valid only for the name `localhost`. Save a copy and put its path in `WAZUH_VERIFY_TLS`:
   `docker compose -f /path/to/wazuh-docker/single-node/docker-compose.yml exec -T wazuh.manager cat /var/ossec/api/configuration/ssl/server.crt > wazuh-api.crt`
3. Start it with `aegis-sensor`. To use Docker instead:
   `docker build -t aegis-sensor . && docker run -d --restart unless-stopped --env-file .env --network single-node_default -p 127.0.0.1:8090:8090 -v aegis-sensor:/data aegis-sensor`.
   For that, set `WAZUH_API_URL=https://wazuh.manager:55000` and `WAZUH_VERIFY_TLS=false`, and take `AEGIS_SENSOR_DB` out of
   `.env`: the container joins Wazuh's private network on the same server, where the certificate's name doesn't match.
4. Put a web server with a certificate in front of it, such as Caddy. It must pass on `Host` and set `X-Forwarded-Proto`,
   as Caddy does by default. The installer refuses a plain `http` address.
5. Let laptops reach that https address and port 1514 (sensor reports). Port 1515 (joining with a password) can stay closed.

The page and Wazuh must share one host name: the sensor reports to the host in the page's address, and saves it as a
number, so the server's internet address should not change.

## Add a laptop

1. Sign in and click **Add a device**. It shows an address with a code.
2. Open that address on the laptop and click **Copy**.
3. Right-click the Start button, choose **Terminal**, right-click to paste, and press Enter. Choose **Yes** when Windows asks.
4. Read what will be collected and type `YES`. Both pages show when the laptop is connected.

A code adds one computer, once, within 30 minutes. It can't sign in or run anything, and only its hash is stored.
Removing the sensor, the test attack, isolation and problems: [docs/windows-laptop.md](docs/windows-laptop.md).

## What is where

| Folder | What it holds |
|---|---|
| `deploy/windows-endpoint/` | Installer, uninstaller, monitoring and Sysmon settings, and a harmless test attack |
| `deploy/wazuh/active-response/` | What an approved response runs on the laptop: block an address, disable an account, isolate, and their reverse |
| `deploy/wazuh/windows-group.sh` | Loads the monitoring settings into Wazuh |
| `aegis_sensor/` | The Add a device service |
| `tests/` | Service tests, and `tests/windows`, which installs and removes everything on a clean GitHub Windows machine |

## Known limits

- Windows 10 and 11 on Intel or AMD only.
- Isolating a real laptop has not been tried yet. The automated test holds back the final firewall change.
- This service does not know which laptops are isolated. The installer refuses to re-add an isolated laptop, but a different
  computer with the same name could take its place while it is offline.
- The Windows detection rules are in agentic_soc. Its `deploy/wazuh/windows-agent.conf` holds the same settings as
  `deploy/windows-endpoint/agent.conf` here: change both together.
