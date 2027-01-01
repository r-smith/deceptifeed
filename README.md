<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-tagline-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/wordmark-tagline-light.svg">
    <img alt="Deceptifeed logo" src="assets/wordmark-tagline-light.svg">
  </picture>
</p>

`Deceptifeed` is a honeypot and threat feed server. It runs multiple deceptive network services (honeypots), while the threat feed lists IP addresses that have interacted with the honeypots. Everything is set up and managed in your browser, where you can also watch honeypot activity as it happens.

When an IP address interacts with a fake server on your network, why should it be allowed to access your real servers? `Deceptifeed` helps you build an automated defense system to reduce such risks. In a typical deployment, it runs alongside your real servers. The honeypots are exposed to the internet, while the threat feed remains private for use with your internal tools.

Most enterprise firewalls support ingesting threat feeds. By pointing to `Deceptifeed`, your firewall can automatically block IP addresses that interact with the honeypots. For other security tools, the threat feed is available in several formats, including plain text, CSV, JSON, STIX, and TAXII.


## Visuals

*Deployment diagram*

<a href="assets/diagram-light.svg?raw=true">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/diagram-dark.png" width="884">
  <source media="(prefers-color-scheme: light)" srcset="assets/diagram-light.png" width="884">
  <img alt="Deceptifeed deployment diagram" src="assets/diagram-light.png" width="884">
</picture>
</a>

<br>
<br>

*Threat feed*

<img alt="The threat feed in the web UI" src="assets/screenshot-webfeed.png" width="860" />

<br>

*Live honeypot activity*

<img alt="Live honeypot activity in the web UI" src="assets/screenshot-live.png" width="860" />

<br>

*Honeypot and threat feed settings*

<img alt="The Config page in the web UI" src="assets/screenshot-config.png" width="860" />


## Quick Start

This section guides you through trying Deceptifeed as quickly as possible. There is nothing to install or configure first. Refer to the [Installation section](#installation) when you're ready to set up a production environment.

### Option 1: Download the binary

1. Download the latest release from the [Releases page](https://github.com/r-smith/deceptifeed/releases).
2. Extract the files and run `deceptifeed`. On Windows, run `deceptifeed.exe`.

```shell
# Extract:
tar xvzf <release>.tar.gz

# Change into the extracted directory:
cd deceptifeed

# Run:
./deceptifeed
```

The first time it runs, Deceptifeed creates its settings, logs, and other files in the folder you run it from.

### Option 2: Docker

```shell
# Pull and run the latest Deceptifeed Docker image:
docker run -d --name deceptifeed -p 2222:2222 -p 8080:8080 -p 8443:8443 -p 0.0.0.0:9000:9000 deceptifeed/server:latest

# (Optional) Delete the container when you're finished testing:
docker rm -f deceptifeed
```

### Try it out

1. Open `http://<your-ip-address>:9000` in a web browser and create a password.
2. Go to **Live** to watch your honeypots.
3. Interact with a honeypot. Each attempt shows up on the Live page.

```shell
# Try to log in to the SSH honeypot:
ssh -p 2222 root@<your-ip-address>

# Send a request to the HTTP honeypot:
curl -v http://<your-ip-address>:8080
```

By default, private IP addresses are not added to the threat feed. To see your own tests in the feed, go to **Config**, edit the threat feed settings, and check **Include private IPs**. Then interact with a honeypot again from another computer and get the feed:

```shell
curl http://<your-ip-address>:9000/json
```

## Installation

### Option 1: Install on a Linux system

An installation script is available to quickly configure a production setup on a Linux system. The script supports only Linux distributions that use **systemd** (Debian, Ubuntu, Red Hat, Arch, SUSE, etc.).

1. Download the latest release from the [Releases page](https://github.com/r-smith/deceptifeed/releases).
2. Extract and run the `install.sh` script.

```shell
# Extract:
tar xvzf <release>.tar.gz

# Change into the extracted directory:
cd deceptifeed

# Install:
sudo ./install.sh
```

The installation script performs the following tasks:
- Creates a low-privilege `deceptifeed` user and group to run Deceptifeed.
- Installs Deceptifeed to `/opt/deceptifeed/`.
- Registers Deceptifeed as a background service and configures it to start automatically at boot.

Once installed:
- Open `http://<your-ip-address>:9000` in a web browser to create a password and set up your honeypots.
- Run `systemctl status deceptifeed` to check the status of the background service.

**_Directory structure_**

```
/opt/deceptifeed/
├── bin/
│   └── deceptifeed
└── data/
    ├── auth.json
    ├── config.xml
    ├── certs/
    ├── feed/
    └── logs/
```

If you upgraded from version 0.70.0 or earlier, your files stay where they were, and `config.xml` is in `/opt/deceptifeed/etc/`.

### Option 2: Docker

1. Create a directory on your host system (for example, `/opt/deceptifeed/`) to store your settings and data.
```shell
mkdir /opt/deceptifeed/
```
2. Run the Deceptifeed Docker container. Its settings and data are saved in the directory from step 1.
```shell
docker run --detach --name deceptifeed \
--env "TZ=America/Los_Angeles" \
--publish 2222:2222 \
--publish 8080:8080 \
--publish 8443:8443 \
--publish 0.0.0.0:9000:9000 \
--restart unless-stopped \
--cap-drop ALL \
--security-opt no-new-privileges \
--volume /opt/deceptifeed/:/data/ \
deceptifeed/server:latest
```
3. Open `http://<your-ip-address>:9000` in a web browser to create a password and set up your honeypots.

Here is a breakdown of the `docker run` arguments:
- `--detach` instructs Docker to run the Deceptifeed container in the background.
- `--env "TZ=xxx/yyy"` sets the time zone. Replace `xxx/yyy` with the TZ identifier for your local time zone. If you prefer UTC time, don't include this argument. Refer to this [list of time zones](https://en.wikipedia.org/wiki/List_of_tz_database_time_zones) for valid TZ identifiers.
- `--publish ####:####` opens a network port on your host machine and maps it to a port inside the container. The first number is the port on your host. The second number is the port that a honeypot or the threat feed uses in Deceptifeed. By default, there is an SSH honeypot on port 2222, an HTTP honeypot on port 8080, an HTTPS honeypot on port 8443, and the threat feed and web UI on port 9000. For example, to have your host listen on port 443 for the HTTPS honeypot, use `--publish 443:8443`.
  - If you add a honeypot in the web UI, it also needs its own `--publish` argument. Remove the container and run it again with the new port. Your settings and data are kept.
  - For UDP honeypots, add `/udp` to the end, such as `--publish 5060:5060/udp`.
- `--restart unless-stopped` ensures Deceptifeed starts automatically when the host boots.
- `--cap-drop ALL` and `--security-opt no-new-privileges` limit what the container can do. Deceptifeed doesn't need any special privileges.
- `--volume /opt/deceptifeed/:/data/` specifies the directory on your host machine where persistent data is stored. If you used a different directory, adjust the path accordingly, but keep `:/data/` unchanged. For example: `--volume /path/to/deceptifeed/directory/:/data/ \`.
- `deceptifeed/server:latest` is the latest Docker image for Deceptifeed, hosted on *Docker Hub*. The image is updated with each official release and can be viewed on [Docker Hub](https://hub.docker.com/r/deceptifeed/server).


## Features

- **Honeypot Servers:**
  - Run any number of honeypots at the same time.
  - Honeypots are low interaction (no simulated environments for attackers to access).
  - **SSH honeypot:** Record and reject login attempts to a fake SSH service.
  - **HTTP/HTTPS honeypot:** Record requested URLs and HTTP headers.
  - **Generic TCP/UDP services:** Record data sent by connecting clients.
- **Threat Feed Server:**
  - A feed of IP addresses that have interacted with your honeypots, delivered over HTTP or HTTPS.
  - Available in plain text, CSV, JSON, STIX, and TAXII.
  - Choose which IP addresses can read the feed, or require a token.
  - Keep your own IP addresses and networks out of the feed with an exclude list.
- **Web UI:**
  - Add, change, and delete honeypots. Changes apply right away.
  - Browse the threat feed, logs, reports, and alerts.
  - Watch honeypot activity live.
- **Reports and Alerts:**
  - Hourly, daily, and weekly reports of honeypot activity.
  - Alerts when an IP address causes a lot of activity in a short time.
  - Available in the web UI and as RSS feeds.
- **Structured Logging:**
  - Honeypot activity is logged as JSON, one entry per line, ready to be collected by your SIEM.
  - Log files roll over automatically, so they don't fill the disk.
- **Security:**
  - Honeypots only record what clients send. They never run it.
  - Attackers are not given simulated or virtual environments.
  - Deceptifeed is self-contained. It's built with only the Go standard library and the Go project's own `golang.org/x` modules.
- **Cross-platform:**
  - Supports Linux, Windows, and FreeBSD.
  - Available as a Docker container.


## Threat Feed

The threat feed provides a list of IP addresses that have interacted with your honeypot services. It is delivered over HTTP or HTTPS for easy integration with firewalls. Most enterprise firewalls support ingesting custom threat feeds, allowing them to automatically block communication with the listed IP addresses.

Configure your firewall to use Deceptifeed as a custom threat feed and set your blocking rules accordingly. Ideally, exclude your honeypot services from any automatic blocking rules.

The threat feed is available in these formats:

| Address | Format |
| --- | --- |
| `/plain` | Plain text, one IP address per line |
| `/csv` | CSV |
| `/json` | JSON |
| `/stix` | STIX indicators |
| `/taxii2/api/` | TAXII 2.1 |

The feed can also be sorted and filtered. For example, `/plain?last_seen_hours=24` only includes IP addresses seen in the last 24 hours. Refer to the **Docs** page in the web UI for all the options.

IP addresses are removed from the feed after 14 days without any activity. You can change this in the threat feed settings.

### Who can read the feed

By default, the feed can be read from any private IP address, without a password. In the threat feed settings, you can:
- Set **Allowed IPs** to choose which IP addresses and networks can read the feed.
- Check **Require a token**, which is then added to the address, such as `/plain?token=<token>`.

The web UI always requires your password and can only be opened from a private IP address. To limit it to certain ones, set **Allowed IPs** under **Web UI access**.

### Samples

**_Sample threat feed in plain text_**

```shell
$ curl http://threatfeed.example.com:9000/plain
```
```
192.0.2.18
192.0.2.99
192.0.2.146
198.51.100.7
198.51.100.41
198.51.100.93
203.0.113.5
203.0.113.24
203.0.113.77
```

**_Sample threat feed in JSON format_**

```shell
$ curl http://threatfeed.example.com:9000/json
```
```json
{
  "threat_feed": [
    {
      "ip": "192.0.2.146",
      "added": "2026-12-12T16:18:36.482913175-08:00",
      "last_seen": "2026-12-15T04:27:59.104882651-08:00",
      "hits": 27
    },
    {
      "ip": "203.0.113.24",
      "added": "2026-12-02T23:09:11.730155402-08:00",
      "last_seen": "2026-12-08T00:40:51.226371948-08:00",
      "hits": 51
    }
  ]
}
```


## Honeypots

Honeypots are added and changed on the **Config** page in the web UI. Each one has its own settings, including the port, what adds an IP address to the threat feed, and what gets logged.

In the logs, `threatfeed` shows whether the entry added or updated the IP address in the threat feed.

### SSH

The SSH honeypot server responds to SSH authentication requests. Each attempt is automatically rejected, while the submitted credentials are logged. There is no actual shell for attackers to access.

**_Sample log from SSH honeypot_**

```json
{
  "time": "2026-12-15T23:08:29.423821763-08:00",
  "event_type": "ssh",
  "source_ip": "198.51.100.7",
  "server_ip": "192.168.0.15",
  "server_port": 22,
  "server_name": "honeypot01",
  "threatfeed": true,
  "event_details": {
    "username": "root",
    "password": "Password1",
    "ssh_client": "SSH-2.0-libssh2_1.10.0"
  }
}
```

### HTTP/HTTPS

The HTTP honeypot server responds to all HTTP requests. By default, the home page asks for a username and password, and every other page returns a 404 error. You can serve your own web pages instead, use a custom error page, and set the response headers, such as `Server`.

You can also add rules to choose which requests add an IP address to the threat feed. If the honeypot is behind a proxy, it can get the real source IP address from an HTTP header or the PROXY protocol.

**_Sample log from HTTP honeypot_**

```json
{
  "time": "2026-12-15T23:01:38.989334656-08:00",
  "event_type": "http",
  "source_ip": "203.0.113.24",
  "server_ip": "192.168.0.15",
  "server_port": 443,
  "server_name": "honeypot01",
  "threatfeed": true,
  "event_details": {
    "method": "GET",
    "path": "/",
    "query": "",
    "user_agent": "Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; AS; rv:11.0) like Gecko",
    "protocol": "HTTP/1.1",
    "host": "www.example.com",
    "headers": {
      "accept": "*/*",
      "accept-encoding": "gzip, br"
    }
  }
}
```

### TCP

The TCP honeypot server lets you create customizable honeypot services that log data from connecting clients. You can define prompts that wait for and record input. For example, you can mimic a Telnet server by showing a welcome banner and then prompting for a username. When data is received, it's logged, and you can follow up with a password prompt. You can include any number of prompts to resemble FTP, SMTP, or other services. The client is disconnected after responding to all the prompts.

**_Sample log from TCP honeypot_**

```json
{
  "time": "2026-12-15T23:41:43.3235296-08:00",
  "event_type": "tcp",
  "source_ip": "192.0.2.146",
  "server_ip": "192.168.0.15",
  "server_port": 25,
  "server_name": "honeypot01",
  "threatfeed": true,
  "event_details": {
    "helo": "HELO example.com",
    "mail_from": "MAIL FROM:<spammer@example.com>",
    "rcpt_to": "RCPT TO:<recipient@example.com>",
    "line1": "Subject: Congratulations! You've won!",
    "line2": "From: Customer Support <spammer@example.com>",
    "line3": "To: recipient@example.com"
  }
}
```

### UDP

The UDP honeypot server records incoming data on the listening port. It does not respond to clients.

Due to the connectionless nature of UDP and the possibility of spoofed source information, UDP honeypots do not integrate with the threat feed. What they receive is always logged, but no further action is taken.

**_Sample log from UDP honeypot_**

```json
{
  "time": "2026-12-15T21:28:58.223738796-08:00",
  "event_type": "udp",
  "source_ip": "198.51.100.41 [unverified]",
  "source_ip_verified": false,
  "server_ip": "192.168.0.15",
  "server_port": 5060,
  "server_name": "honeypot01",
  "threatfeed": false,
  "event_details": {
    "data": "OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/UDP nm;branch=foo;rport\r\nMax-Forwards: 70\r\nTo: <sip:nm@nm>\r\nFrom: <sip:nm@nm>;tag=root\r\nCall-ID: 50000\r\nCSeq: 63104 OPTIONS\r\nContact: <sip:nm@nm>\r\nAccept: application/sdp\r\nContent-Length: 0\r\n\r\n"
  }
}
```


## Upgrading

Your settings and data are kept when you upgrade. Check the [release notes](https://github.com/r-smith/deceptifeed/releases) first for anything that has changed.

### Binary

**If you originally installed using the installation script:**
1. Download the latest release from the [Releases page](https://github.com/r-smith/deceptifeed/releases).
2. Extract the files.
3. Run `install.sh`. The script will detect the existing installation and prompt you to upgrade.
   - Optionally, you can add `--yes` to automatically confirm the upgrade prompt.
```shell
# Extract:
tar xvzf <release>.tar.gz

# Change into the extracted directory:
cd deceptifeed

# Install (add `--yes` to auto-confirm the upgrade):
sudo ./install.sh
```

**If you did not use the installation script:**
1. Download the latest release from the [Releases page](https://github.com/r-smith/deceptifeed/releases).
2. Extract the files.
3. Replace the existing `deceptifeed` binary with the new version.

### Docker

1. Pull the latest version of the Deceptifeed image:
```shell
docker pull deceptifeed/server:latest
```
2. Stop and remove the existing container:
```shell
docker stop deceptifeed
docker rm deceptifeed
```
3. Recreate the container with the new image:
```shell
# The `docker run` command will vary depending on how you originally ran the container.
# If you used the example from this documentation, it will look like this:
docker run --detach --name deceptifeed \
--env "TZ=America/Los_Angeles" \
--publish 2222:2222 \
--publish 8080:8080 \
--publish 8443:8443 \
--publish 0.0.0.0:9000:9000 \
--restart unless-stopped \
--cap-drop ALL \
--security-opt no-new-privileges \
--volume /opt/deceptifeed/:/data/ \
deceptifeed/server:latest
```


## Uninstalling

### Binary

**If you originally installed using the installation script:**
1. Re-run `install.sh` with the `--uninstall` option.
```shell
sudo ./install.sh --uninstall
```

**If you did not use the installation script:**
1. Delete the `deceptifeed` binary, `config.xml`, `auth.json`, and the `certs`, `feed`, and `logs` folders.

### Docker

```shell
docker stop deceptifeed
docker rm deceptifeed
```

Your settings and data are still in the directory you created during installation, such as `/opt/deceptifeed/`. Delete it if you no longer need it.
