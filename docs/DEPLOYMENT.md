# Deploying NetDIFT on Linux

NetDIFT only controls traffic that passes through it. Setting `http_proxy` is not enough, because a hijacked agent can ignore it and connect directly. This guide makes NetDIFT the agent's only way out, so a bypass attempt fails instead of going unseen.

There are two setups:

| | [Network namespace](#option-a-network-namespace) | [Dedicated user](#option-b-dedicated-user) |
| :--- | :--- | :--- |
| How it works | The agent runs in a network with no route anywhere except NetDIFT | Firewall rules match the agent's Linux user |
| Taint tracking | Each agent has its own address, so its own taint floor | Every local process shares one taint floor |
| Use it when | You can choose. This is the stronger setup | The agent must stay in the host's network |

Both need root to install, `nftables`, `iproute2`, and systemd. The agent must run as an unprivileged user, never as root, and must not have `sudo` or membership in the `docker` group. Any of those lets it undo the setup.

## Before you start

**Give agents `http://` URLs where you can.** Most clients send `CONNECT` for an `https://` URL, and NetDIFT refuses that by default because it could not inspect the traffic. For a service that needs HTTPS, set `upstream_tls: true` on its origin and give the agent the `http://` URL. NetDIFT inspects the request and makes the HTTPS connection itself:

```yaml
  - name: "ticket-system"
    host_patterns:
      - "tickets.example.com"
    integrity: "semi_trusted"
    confidentiality: "internal"
    role: "standard"
    upstream_tls: true
```

If the service's certificate comes from an internal CA, put that CA in a PEM file and set `server.upstream_ca_file` to its path. Do not open port 443 in the firewall instead. That traffic would skip every NetDIFT check.

Some tools insist on `https://` URLs. For those, set `allow_connect: true` on the origin instead. NetDIFT then checks only the host, and cuts the connection once the agent's taint rules it out. Anything inside goes unseen, so allow it per host and avoid it on the `"*"` entry. [CONNECT tunnels](ARCHITECTURE.md#connect-tunnels-srctunnelrs) lists the limits.

**For an agent that drives Chrome or Edge,** also set `allow_encrypted_client_hello: true` on each origin it may visit, and start the browser with `--proxy-server=http://<proxy address>`. That flag alone does not stop traffic from going around NetDIFT, so keep the network rules in this guide. Pages load images and scripts from other hosts, and each host needs both settings. NetDIFT accepts the second one only on origins with `role: "external"`, `integrity: "untrusted"`, and no `allow_egress_in_trifecta`, so it does not cover trusted internal sites. The setting makes the host check weaker: a hijacked agent could reach another site on the same CDN as an approved one. It is off by default and needs v0.3.1 or newer.

**This guide needs v0.3.0 or newer.** Earlier versions do not have `--dns-upstream`, `upstream_tls`, or `allow_connect`.

**Responses are buffered.** NetDIFT reads a whole response before passing it on, up to 4 MiB, and gives up after `server.io_timeout_ms` (10 seconds by default). Streamed responses arrive all at once. Raise the timeout if your model or tools take longer.

## Common setup

Create the two users and install the binary:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin netdift
sudo useradd --create-home --shell /bin/bash agent
sudo install -m 0755 netdift /usr/local/bin/netdift
sudo install -d -m 0755 /etc/netdift
sudo install -m 0644 policies/default_policy.yaml /etc/netdift/policy.yaml
printf 'NETDIFT_SECRET=%s\nNETDIFT_ADMIN_TOKEN=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 24)" |
  sudo install -m 0600 /dev/stdin /etc/netdift/netdift.env
```

Then edit `/etc/netdift/policy.yaml` so that `origins` describes your own services. List every internal name with a role other than `external`. NetDIFT refuses to connect an `external` name to a private address, over both HTTP and DNS.

By default the agent can still read from sites you have not listed over `http://`. If it should reach only the hosts you list, remove the `"*"` origin and set `enforcement.block_unlisted_origins: true`. This needs a version newer than v0.3.1. The network rules below are still needed, because the setting only covers traffic that passes through NetDIFT. Origins with `allow_encrypted_client_hello: true` keep the CDN gap described above.

## Option A: network namespace

The agent gets its own network with one link to the host. NetDIFT listens on the host's end, `10.200.0.1`. The agent's network has no default route, so nothing else is reachable.

`/etc/netdift/agent.nft` limits what the agent can reach on the host itself:

```nft
table inet netdift
delete table inet netdift
table inet netdift {
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "nd-agent0" ip daddr 10.200.0.1 tcp dport 8090 accept
    iifname "nd-agent0" ip daddr 10.200.0.1 udp dport 53 accept
    iifname "nd-agent0" reject
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "nd-agent0" reject
    oifname "nd-agent0" reject
  }
}
```

These rules cannot override a firewall you already have. If `ufw` or `firewalld` blocks incoming traffic, allow TCP 8090 and UDP 53 on `nd-agent0` there too.

`/usr/local/sbin/netdift-agent-net` builds the network:

```sh
#!/bin/sh
set -eu
nft -f /etc/netdift/agent.nft

ip link del nd-agent0 2>/dev/null || true
ip netns del agent 2>/dev/null || true
ip netns add agent
ip link add nd-agent0 type veth peer name eth0 netns agent
ip addr add 10.200.0.1/30 dev nd-agent0
ip link set nd-agent0 up
ip -n agent addr add 10.200.0.2/30 dev eth0
ip -n agent link set lo up
ip -n agent link set eth0 up

mkdir -p /etc/netns/agent
echo 'nameserver 10.200.0.1' > /etc/netns/agent/resolv.conf
```

Make it executable with `sudo chmod 0755 /usr/local/sbin/netdift-agent-net`, then add three services.

`/etc/systemd/system/netdift-agent-net.service`:

```ini
[Unit]
Description=Isolated network for the NetDIFT agent
Before=netdift.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/netdift-agent-net

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/netdift.service`:

```ini
[Unit]
Description=NetDIFT gateway
Requires=netdift-agent-net.service
After=netdift-agent-net.service network-online.target
Wants=network-online.target

[Service]
User=netdift
EnvironmentFile=/etc/netdift/netdift.env
ExecStart=/usr/local/bin/netdift serve --policy /etc/netdift/policy.yaml --proxy-listen 10.200.0.1:8090 --dns-listen 10.200.0.1:53 --dns-upstream 1.1.1.1 --allow-non-loopback
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

`--allow-non-loopback` is needed because the DNS guard listens on `10.200.0.1`. The admin console stays on `127.0.0.1:8091`, which the agent cannot reach.

`/etc/systemd/system/agent.service`:

```ini
[Unit]
Description=AI agent behind NetDIFT
Requires=netdift.service
After=netdift.service

[Service]
User=agent
ExecStart=/usr/local/bin/your-agent
Environment=http_proxy=http://10.200.0.1:8090 HTTP_PROXY=http://10.200.0.1:8090
Environment=https_proxy=http://10.200.0.1:8090 HTTPS_PROXY=http://10.200.0.1:8090
NetworkNamespacePath=/run/netns/agent
TemporaryFileSystem=/run
BindReadOnlyPaths=/etc/netns/agent/resolv.conf:/etc/resolv.conf
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
CapabilityBoundingSet=
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

Three of these settings close gaps that a network namespace leaves open:

- `TemporaryFileSystem=/run` hides the host's Unix sockets, which ignore network namespaces. Without it, the agent could resolve names through systemd-resolved, or use Docker or D-Bus, without NetDIFT seeing any of it.
- `RestrictAddressFamilies` blocks other socket types, such as `AF_VSOCK`, that can reach outside the namespace.
- `NoNewPrivileges` stops the agent from gaining rights through `sudo` or other setuid programs.

`https_proxy` is set so that HTTPS attempts that you have not allowed fail immediately with a clear `403` instead of a confusing network error.

Start everything:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now netdift-agent-net netdift agent
```

If you restart `netdift-agent-net`, restart the agent as well, because the old network is replaced.

**More than one agent:** give each its own namespace, link, `/30` network, and user, and run one NetDIFT per network. Agents that share a namespace share a taint floor.

## Option B: dedicated user

The agent stays in the host's network, and firewall rules reject everything its user sends except traffic to NetDIFT. NetDIFT keeps its default loopback addresses, so `--allow-non-loopback` is not needed.

`/etc/netdift/agent-user.nft`:

```nft
table inet netdift_user
delete table inet netdift_user
table inet netdift_user {
  chain nat_output {
    type nat hook output priority dstnat; policy accept;
    meta skuid "agent" meta nfproto ipv4 udp dport 53 redirect to :5353
  }
  chain output {
    type filter hook output priority filter; policy accept;
    meta skuid "agent" ip daddr 127.0.0.1 tcp dport 8090 accept
    meta skuid "agent" ip daddr 127.0.0.1 udp dport 5353 accept
    meta skuid "agent" reject
  }
}
```

The `redirect` rule sends the agent's DNS queries to the guard, whatever resolver the host is configured to use.

Load the rules with `sudo nft -f /etc/netdift/agent-user.nft`, and load them at boot before the agent starts, for example from a oneshot service like the one in Option A. Use the same `netdift.service`, without the `netdift-agent-net` lines and with this command:

```ini
ExecStart=/usr/local/bin/netdift serve --policy /etc/netdift/policy.yaml --dns-upstream 1.1.1.1
```

Use the same `agent.service`, with `127.0.0.1` in the proxy addresses and without the `NetworkNamespacePath` and `BindReadOnlyPaths` lines. Keep `TemporaryFileSystem=/run`. If `/etc/resolv.conf` is a link into `/run`, as on Ubuntu, add this line so the agent can still read it:

```ini
BindReadOnlyPaths=/run/systemd/resolve/stub-resolv.conf
```

This setup is weaker in two ways:

- **It depends on the agent's user.** The rules do nothing for a process that runs as anyone else.
- **Taint is shared.** NetDIFT treats all of `127.0.0.1` as one client, so if another local program uses the proxy and becomes tainted, the agent is restricted too.

## Reaching a hosted model

There are two ways to do this. In both, raise `server.io_timeout_ms` in `/etc/netdift/policy.yaml` to cover your slowest completion, such as `120000`.

**Whatever the agent puts in a prompt reaches your model provider**, including secrets it has read. The examples set `allow_egress_in_trifecta: true`, which keeps the agent able to think after it has read something confidential and something untrusted.

### Directly

The default policy already sets `upstream_tls: true` for `api.openai.com`, `api.anthropic.com`, and `generativelanguage.googleapis.com`. Set the agent's model base URL to the `http://` form, such as `http://api.openai.com/v1`. For another provider, add its host name to the `llm-inference-api` origin.

The agent holds the API key in this setup. A hijacked agent could misuse that key, or send data to the same provider under an attacker's key. Use a gateway if that matters to you.

### Through a gateway that holds the key

Run a model gateway on the NetDIFT host, listening on `127.0.0.1:4000`. It holds the provider's API key, so the agent never sees it. Give it a name in the host's `/etc/hosts`:

```text
127.0.0.1 llm.internal
```

Add the name to `/etc/netdift/policy.yaml`, above the final `"*"` entry, because the first match wins:

```yaml
  - name: "llm-gateway"
    host_patterns:
      - "llm.internal"
    integrity: "trusted"
    confidentiality: "public"
    role: "standard"
    allow_egress_in_trifecta: true
```

Set the agent's model base URL to `http://llm.internal:4000`, and remove the `llm-inference-api` origin so the agent cannot go around the gateway once it is tainted.

Configure the gateway to reach only that provider, and turn off provider-side tools such as web search or URL fetching. Otherwise they become a way out that NetDIFT cannot see.

NetDIFT resolves HTTP targets through the host's own resolver, including `/etc/hosts`, and not through `--dns-upstream`.

## Check that it holds

Run these checks as the agent, not as root. This opens a shell with the same restrictions as the Option A service:

```bash
sudo systemd-run --pty --wait --collect \
  -p User=agent \
  -p NetworkNamespacePath=/run/netns/agent \
  -p TemporaryFileSystem=/run \
  -p BindReadOnlyPaths=/etc/netns/agent/resolv.conf:/etc/resolv.conf \
  -p RestrictAddressFamilies="AF_INET AF_INET6 AF_UNIX AF_NETLINK" \
  -p CapabilityBoundingSet= \
  -p NoNewPrivileges=yes \
  -p PrivateTmp=yes \
  /bin/bash
```

For Option B, drop the `NetworkNamespacePath` line, bind the `resolv.conf` path described there, and use `127.0.0.1` below.

| Check | Expected |
| :--- | :--- |
| `curl -x http://10.200.0.1:8090 http://example.com/` | The page |
| `curl --noproxy '*' -m 5 http://1.1.1.1/` | Fails to connect |
| `curl -m 5 http://10.200.0.1:8091/` | Fails to connect (admin console) |
| `curl -m 5 http://10.200.0.1:22/` | Fails to connect (other host services) |
| `curl -x http://10.200.0.1:8090 https://example.com/` | `403` from the proxy, unless you set `allow_connect` for it |
| `curl -x http://10.200.0.1:8090 http://api.openai.com/v1/models` | `401` from OpenAI, asking for an API key |
| `getent ahostsv4 example.com` | The real address |
| `dig @1.1.1.1 example.com` | Option A: no servers could be reached. Option B: an answer from NetDIFT, because the query is redirected |
| `ls /run/docker.sock /run/dbus` | No such file |

Every request and query that reached NetDIFT, allowed or blocked, appears in the admin console at `http://127.0.0.1:8091` on the host. The direct attempts do not, because they never got that far.

Repeat the checks after a reboot, and after any change to the host's firewall.

## What this does not cover

- **Windows, macOS, Docker, and Kubernetes.** The same principle applies: the agent's only route must be NetDIFT.
- **Files and local processes.** An agent that can write a file another program acts on, or talk to a program over a socket outside `/run`, can get that program to connect for it. Use your usual sandboxing for these.
- **Kernel exploits.** Namespaces share the host's kernel. Use a virtual machine if you need a stronger boundary.
- **Restarts.** NetDIFT keeps taint in memory, so restarting it clears every label. `Requires=netdift.service` in the agent's unit makes systemd restart the agent too, including after a NetDIFT crash, so it does not carry on with data in its context that NetDIFT has forgotten about. An agent that saves its history to disk can still bring that data back.
