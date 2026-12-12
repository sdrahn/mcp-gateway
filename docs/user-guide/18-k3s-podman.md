# 18. Tutorial: a demo of the gateway on k3s in a Podman pod (SLES 16, SL Micro 6.2)

> **A demo, not a deployment.** This tutorial builds a demo on one host,
> to try the gateway and see how its parts fit together. Never run it this
> way in production. The cluster's single node runs in a privileged
> container. A demo CA, whose key sits in your home directory, signs every
> certificate. Keycloak keeps its data in its built-in database, with
> passwords written into its manifest, and the role data lets one demo
> user approve everything. Each of these shortcuts is named where it is
> taken.

At the end of this tutorial, one SLES 16.0 or SUSE Linux Micro 6.2 host
runs:

- a one-node Kubernetes cluster: k3s in a Podman pod, started by systemd;
- Keycloak in the cluster, the identity provider people sign in with;
- the gateway in the cluster, with its console and approval page;
- an MCP server in the cluster (`echo`), and the same server started by
  the gateway in a pod of its own for each agent (`echo-stdio`);
- an agent, a ServiceAccount of the cluster, whose calls to `echo` go
  through and whose calls to `echo-stdio` wait until an operator approves
  them in the console.

Every step is a command to paste, run as root on the host. A block
whose first line names a file, such as `# ~/mcp/keycloak.yaml`, is that
file: save it under that name, with an editor or with
`cat >~/mcp/keycloak.yaml`, paste, then Ctrl-D. The commands and files
assume the host's name and address below; replace them where they occur.

| | Here |
|---|---|
| The host's name | `k3s-host.example.com` |
| The host's address | `192.0.2.10` |
| The working directory | `~/mcp` |

The name does not need to be in your DNS. The cluster learns it in
step 4, and the computer whose browser you use needs it in its
`/etc/hosts` (step 10).

*Status: tested. The project's CI runs this tutorial as written on every
change (`test/k3s-tutorial`), from the first command to alice's approval,
and fails if a step fails or does not show what the tutorial says it
shows. It runs on Ubuntu 24.04 with Podman 4.9 instead of SLES, so it
uses the commands of the box "Without systemd" in step 2 in place of the
Quadlet files, and a script does what step 10 does in a browser. The
tutorial follows the gateway's latest release, which CI checks too
(`tools/check-tutorial`): the image of an older one is gone. The whole
tutorial, with the Quadlet files of step 2 and alice's approval in a
real browser, has been tested on SLES 16 and SL Micro 6.2 with the
gateway's release 2.2.0: the two are one product, SL Micro with an
immutable root filesystem, and step 1 shows the one place where their
commands differ. CI covers neither the Quadlet files nor a real browser:
tell the project what differs on your host.*

## What you build

```
host k3s-host.example.com (192.0.2.10)
└── Podman pod "k3s"         10.89.10.10 on the Podman network "k3s"
    ├── publishes 6443 → k3s's API server            (kubectl, helm)
    ├── publishes 9443 → the gateway's Service        (agents, the console)
    ├── publishes 9444 → Keycloak's Service           (sign-in)
    └── container "k3s-server": rancher/k3s, privileged, data on the volume k3s-data
        └── Kubernetes
            ├── keycloak        Keycloak, the realm "mcp" with the user alice
            ├── mcp-gateway     the gateway's pod: gateway, OPA, role data renderer
            ├── mcp-instances   echo-stdio's instances, a pod for each agent
            ├── mcp-servers     echo, an MCP server that speaks HTTP
            └── agents          the ServiceAccount demo-agent
```

The gateway and Keycloak are Services of type `LoadBalancer`. k3s's
ServiceLB puts them on ports 9443 and 9444 of the cluster's node, which
the pod publishes on the same ports of the host. Inside the cluster,
the host's name resolves to the node, so the same URLs work inside and
outside: `https://k3s-host.example.com:9443` for the gateway and
`https://k3s-host.example.com:9444` for Keycloak. The ports are not 8443
because 8443 is where a gateway installed from the packages usually
listens. A pod whose port is taken does not start.

## 1. Prepare the host

**Packages.** On SLES 16 (registered):

```bash
zypper install podman openssl curl tar
```

SL Micro 6.2 comes with Podman. Install the rest in a transaction, then
reboot into it:

```bash
transactional-update pkg install openssl curl tar
reboot
```

Quadlet `.pod` files need Podman 5.0 or later, which both systems have.
Check:

```bash
podman --version
```

**cgroup v2.** k3s's kubelet refuses cgroup v1. SLES 16 and SL Micro 6.2
use v2. Check that it prints `cgroup2fs`:

```bash
stat -fc %T /sys/fs/cgroup
```

**Kernel modules and limits.** The k3s container cannot load kernel
modules, so the host loads the bridge's netfilter and overlay, now and
at each boot. It also raises the inotify limits, which the cluster's
pods share with the host. On SL Micro, `/etc` is writable outside a
transaction.

<!-- ci: run -->
```bash
cat >/etc/modules-load.d/k3s.conf <<'EOF'
br_netfilter
overlay
EOF
systemctl restart systemd-modules-load.service

cat >/etc/sysctl.d/90-k3s.conf <<'EOF'
fs.inotify.max_user_instances = 8192
fs.inotify.max_user_watches = 524288
EOF
sysctl --system >/dev/null
```

**Firewall.** Where firewalld runs (SLES 16 has it by default), open the
gateway's and Keycloak's ports to other computers. The API server's port
is for running `kubectl` elsewhere, and is optional:

```bash
firewall-cmd --permanent --add-port=9443/tcp --add-port=9444/tcp
firewall-cmd --permanent --add-port=6443/tcp       # optional
firewall-cmd --reload
```

**SELinux** stays enforcing on the host. The k3s container is
privileged, so SELinux does not separate it from the host: one of the
demo's shortcuts.

## 2. k3s in a Podman pod

The cluster is four Quadlet files in `/etc/containers/systemd`:

- a Podman network with a fixed address for the pod, so the node keeps
  its address across restarts;
- the pod, with its published ports;
- a volume for k3s's data;
- the k3s container itself.

```bash
cat >/etc/containers/systemd/k3s.network <<'EOF'
[Network]
NetworkName=k3s
Subnet=10.89.10.0/24
EOF

cat >/etc/containers/systemd/k3s.pod <<'EOF'
[Pod]
PodName=k3s
Network=k3s.network
# The API server, the gateway and Keycloak.
PublishPort=6443:6443
PublishPort=9443:9443
PublishPort=9444:9444
PodmanArgs=--hostname=k3s --ip=10.89.10.10
EOF

cat >/etc/containers/systemd/k3s-data.volume <<'EOF'
[Volume]
VolumeName=k3s-data
EOF

cat >/etc/containers/systemd/k3s-server.container <<'EOF'
[Unit]
Description=k3s server in the Podman pod k3s

[Container]
ContainerName=k3s-server
Pod=k3s.pod
Image=docker.io/rancher/k3s:v1.36.6-k3s1
# Traefik off: ServiceLB exposes the gateway's and Keycloak's own TLS.
# --tls-san: the API server's certificate names the host too.
# conntrack-max-per-core=0: kube-proxy cannot set the host's conntrack
# limit from the pod's network namespace.
Exec=server --disable=traefik --tls-san=k3s-host.example.com --tls-san=192.0.2.10 --kube-proxy-arg=conntrack-max-per-core=0
PodmanArgs=--privileged
Tmpfs=/run
Tmpfs=/var/run
Ulimit=nofile=65535:65535
Volume=k3s-data.volume:/var/lib/rancher/k3s

[Service]
Restart=always
TimeoutStartSec=900

[Install]
WantedBy=multi-user.target
EOF
```

Check what Quadlet makes of them, then start the container. systemd
starts the network, the volume and the pod first.

```bash
/usr/lib/systemd/system-generators/podman-system-generator --dryrun | grep -E '^(ExecStart|---)'
systemctl daemon-reload
systemctl start k3s-server.service
```

<details>
<summary>Without systemd: the same with podman commands</summary>

These commands build the same pod by hand. They suit a quick try, or a
Podman older than 5.0, and they are what the project's CI runs. Nothing
starts them again after a reboot.

<!-- ci: run -->
```bash
podman network create --subnet 10.89.10.0/24 k3s
podman pod create --name k3s --hostname k3s --network k3s --ip 10.89.10.10 \
    --publish 6443:6443 --publish 9443:9443 --publish 9444:9444
podman volume create k3s-data
podman run -d --name k3s-server --pod k3s --privileged \
    --tmpfs /run --tmpfs /var/run --ulimit nofile=65535:65535 \
    -v k3s-data:/var/lib/rancher/k3s \
    docker.io/rancher/k3s:v1.36.6-k3s1 \
    server --disable=traefik --tls-san=k3s-host.example.com --tls-san=192.0.2.10 \
    --kube-proxy-arg=conntrack-max-per-core=0
```

To move to the Quadlet files afterwards, remove the pod and the network
(`podman pod rm -f k3s; podman network rm k3s`), but keep the volume:
the Quadlet volume of the same name takes it over.

</details>

The first start pulls k3s's images and takes a minute or two. Wait
until the node is ready:

<!-- ci: run -->
```bash
until podman exec k3s-server kubectl get nodes 2>/dev/null | grep ' Ready ' >/dev/null; do sleep 5; done
podman exec k3s-server kubectl get nodes
```

```
NAME   STATUS   ROLES           AGE   VERSION
k3s    Ready    control-plane   1m    v1.36.6+k3s1
```

## 3. kubectl and helm on the host

`kubectl` is the k3s binary from the image: it is static, and when
named `kubectl` it acts as kubectl. On SL Micro, `/usr/local` is
writable outside a transaction. Helm comes from its release; on aarch64,
use `linux-arm64` in place of `linux-amd64`.

<!-- ci: run -->
```bash
podman cp k3s-server:/bin/k3s /usr/local/bin/k3s
ln -sf k3s /usr/local/bin/kubectl
mkdir -p ~/.kube
podman exec k3s-server cat /etc/rancher/k3s/k3s.yaml >~/.kube/config
chmod 600 ~/.kube/config
export KUBECONFIG=~/.kube/config

curl -fsSL https://get.helm.sh/helm-v3.22.1-linux-amd64.tar.gz | tar -xz -C /tmp
install -m 0755 /tmp/linux-amd64/helm /usr/local/bin/helm

# k3s creates its system Deployments just after the node is ready.
until kubectl -n kube-system get deployment coredns local-path-provisioner metrics-server >/dev/null 2>&1; do sleep 2; done
kubectl -n kube-system wait --for=condition=Available deployment --all --timeout=5m
helm version --short
```

The kubeconfig names `https://127.0.0.1:6443`, the pod's published
port. To use it on another computer, change the server to
`https://k3s-host.example.com:6443`. In a new shell, run
`export KUBECONFIG=~/.kube/config` again.

## 4. The demo CA and the host's name in the cluster

Everything in the demo uses one certificate, for the host's name and
for the gateway's name inside the cluster. A CA of its own signs it, and
whoever trusts `ca.pem` trusts the demo: the gateway, `curl`, and your
browser once you import the CA there. This is one of the demo's
shortcuts: in production, use your organization's CA, and keep its key
off the host.

<!-- ci: run -->
```bash
mkdir -p ~/mcp && cd ~/mcp
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
    -subj "/CN=mcp-gateway demo CA" -keyout ca.key -out ca.pem
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj /CN=k3s-host.example.com -keyout tls.key -out tls.csr
printf 'subjectAltName=DNS:k3s-host.example.com,DNS:mcp-gateway.mcp-gateway.svc\nextendedKeyUsage=serverAuth\n' >tls.ext
openssl x509 -req -in tls.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 \
    -extfile tls.ext -out tls.crt
```

**The host's name in the cluster.** The cluster's pods resolve names with
the cluster's DNS, CoreDNS. CoreDNS asks the host's resolvers, but never
reads the host's `/etc/hosts`. The gateway's pod must reach Keycloak at
the name in Keycloak's tokens, `k3s-host.example.com`, so CoreDNS gets
that name with the node's address. k3s reads extra CoreDNS server blocks
from the ConfigMap `coredns-custom`:

<!-- ci: file -->
```yaml
# ~/mcp/coredns-custom.yaml
apiVersion: v1
kind: ConfigMap
metadata: {name: coredns-custom, namespace: kube-system}
data:
  k3s-host.server: |
    k3s-host.example.com:53 {
        hosts {
            10.89.10.10 k3s-host.example.com
        }
    }
```

<!-- ci: run -->
```bash
kubectl apply -f ~/mcp/coredns-custom.yaml
kubectl -n kube-system rollout restart deploy/coredns
kubectl -n kube-system rollout status deploy/coredns
```

## 5. Keycloak in the cluster

Keycloak runs in its own namespace, from its own image, and imports a
realm at its start. The realm is `mcp`, with:

- the group `ops`, the operators who decide on approvals;
- the user `alice` in it, with the password `demo-alice`;
- the client `mcp-gateway-console`, which the gateway's console and
  approval page sign people in with. It puts the user's groups into the
  ID token, as the claim `groups`.

These are demo shortcuts too. The database is Keycloak's built-in one in
the pod (`dev-file`), so changes made in Keycloak's admin console are
lost when the pod restarts and the realm is imported again. The admin's
and alice's passwords are in the manifest.

<!-- ci: file -->
```yaml
# ~/mcp/keycloak.yaml
apiVersion: v1
kind: Namespace
metadata: {name: keycloak}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: keycloak-realm, namespace: keycloak}
data:
  mcp-realm.json: |
    {
      "realm": "mcp",
      "enabled": true,
      "groups": [{"name": "ops"}],
      "users": [{
        "username": "alice", "enabled": true,
        "email": "alice@example.com", "emailVerified": true,
        "firstName": "Alice", "lastName": "Operator",
        "credentials": [{"type": "password", "value": "demo-alice", "temporary": false}],
        "groups": ["/ops"]
      }],
      "clients": [{
        "clientId": "mcp-gateway-console",
        "name": "mcp-gateway console",
        "enabled": true,
        "publicClient": true,
        "standardFlowEnabled": true,
        "directAccessGrantsEnabled": false,
        "redirectUris": ["https://k3s-host.example.com:9443/approvals/callback"],
        "attributes": {
          "pkce.code.challenge.method": "S256",
          "post.logout.redirect.uris": "https://k3s-host.example.com:9443/approvals/signed-out"
        },
        "protocolMappers": [{
          "name": "groups", "protocol": "openid-connect",
          "protocolMapper": "oidc-group-membership-mapper",
          "config": {"claim.name": "groups", "full.path": "false",
                     "id.token.claim": "true", "access.token.claim": "true",
                     "userinfo.token.claim": "true"}
        }]
      }]
    }
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: keycloak, namespace: keycloak}
spec:
  replicas: 1
  selector: {matchLabels: {app: keycloak}}
  template:
    metadata: {labels: {app: keycloak}}
    spec:
      automountServiceAccountToken: false
      containers:
        - name: keycloak
          image: quay.io/keycloak/keycloak:26.8.2
          args: ["start", "--import-realm"]
          env:
            # Its issuer: https://k3s-host.example.com:9444/realms/mcp
            - {name: KC_HOSTNAME, value: "https://k3s-host.example.com:9444"}
            - {name: KC_HTTP_ENABLED, value: "false"}
            - {name: KC_HTTPS_CERTIFICATE_FILE, value: /opt/keycloak/conf/tls/tls.crt}
            - {name: KC_HTTPS_CERTIFICATE_KEY_FILE, value: /opt/keycloak/conf/tls/tls.key}
            - {name: KC_HEALTH_ENABLED, value: "true"}
            - {name: KC_DB, value: dev-file}          # demo: no real database
            - {name: KC_BOOTSTRAP_ADMIN_USERNAME, value: admin}
            - {name: KC_BOOTSTRAP_ADMIN_PASSWORD, value: demo-admin}
          ports:
            - {name: https, containerPort: 8443}
            - {name: management, containerPort: 9000}
          startupProbe:
            httpGet: {path: /health/started, port: management, scheme: HTTPS}
            periodSeconds: 5
            failureThreshold: 60
          readinessProbe:
            httpGet: {path: /health/ready, port: management, scheme: HTTPS}
            periodSeconds: 10
          resources:
            requests: {cpu: 250m, memory: 512Mi}
            limits: {memory: 1536Mi}
          volumeMounts:
            - {name: realm, mountPath: /opt/keycloak/data/import, readOnly: true}
            - {name: tls, mountPath: /opt/keycloak/conf/tls, readOnly: true}
      volumes:
        - name: realm
          configMap: {name: keycloak-realm}
        # Keycloak runs as uid 1000 in group 0, which may read 0440.
        - name: tls
          secret: {secretName: keycloak-tls, defaultMode: 0440}
---
apiVersion: v1
kind: Service
metadata: {name: keycloak, namespace: keycloak}
spec:
  type: LoadBalancer
  selector: {app: keycloak}
  ports: [{name: https, port: 9444, targetPort: https}]
```

<!-- ci: run -->
```bash
cd ~/mcp
kubectl apply -f keycloak.yaml
kubectl -n keycloak create secret tls keycloak-tls --cert tls.crt --key tls.key --dry-run=client -o yaml | kubectl apply -f -
kubectl -n keycloak rollout status deploy/keycloak --timeout=10m
```

Check that Keycloak answers on the host's port 9444. The answer names
the issuer that the gateway is configured with in step 7. On the host,
`--resolve` sends the host's name to `127.0.0.1`, here and in the steps
after: Podman forwards the published ports from there on every host,
while a connection from the host to its own address may not get its
answer back (on a bridge such as `br0`, for one). Other computers use
the host's address:

<!-- ci: run keycloak -->
```bash
curl -sS --cacert ~/mcp/ca.pem --resolve k3s-host.example.com:9444:127.0.0.1 \
    https://k3s-host.example.com:9444/realms/mcp/.well-known/openid-configuration | cut -c1-120
```

```
{"issuer":"https://k3s-host.example.com:9444/realms/mcp","authorization_endpoint":...
```

## 6. The MCP server and the agent's account

**The sources.** The gateway's Helm chart and the demo's MCP server come
from the gateway's release 2.2.0:

<!-- ci: run -->
```bash
cd ~/mcp
curl -fsSL https://github.com/sdrahn/mcp-gateway/archive/refs/tags/v2.2.0.tar.gz | tar -xz
```

**The echo server.** `echo` is a small MCP server from the gateway's
tests, with one tool, `echo`, which answers with the text it was given
(`echo: <text> (call <n>)`).
It speaks MCP over HTTP, and with `-stdio` over its standard input and
output. Build its image in SUSE's Go container, so the host needs no Go,
and import it into the cluster's container runtime. Nothing pulls it
from a registry.

<!-- ci: run -->
```bash
cd ~/mcp/mcp-gateway-2.2.0
mkdir -p build
podman run --rm -v "$PWD":/src:Z -w /src -e CGO_ENABLED=0 -e GOTOOLCHAIN=local \
    registry.suse.com/bci/golang:1.26 go build -o build/echo ./test/kind/echo
podman build -f test/kind/echo/Containerfile --build-arg BASE=registry.suse.com/bci/bci-micro:16.0 \
    -t localhost/mcp-echo:1 build
podman save localhost/mcp-echo:1 | podman exec -i k3s-server ctr images import -
podman exec k3s-server crictl images | grep mcp-echo
```

**The server, and the agent's account.** The echo server runs in the
namespace `mcp-servers`. A NetworkPolicy lets only the gateway's pods
reach it, so no agent can call it directly and bypass the gateway's
policy. The agent is the ServiceAccount `demo-agent` in the namespace
`agents`.

<!-- ci: file -->
```yaml
# ~/mcp/cluster.yaml
apiVersion: v1
kind: Namespace
metadata: {name: mcp-servers}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: echo, namespace: mcp-servers}
spec:
  replicas: 1
  selector: {matchLabels: {app: echo}}
  template:
    metadata: {labels: {app: echo}}
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: echo
          image: localhost/mcp-echo:1
          imagePullPolicy: Never      # imported above
          ports: [{name: http, containerPort: 8080}]
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
---
apiVersion: v1
kind: Service
metadata: {name: echo, namespace: mcp-servers}
spec:
  selector: {app: echo}
  ports: [{name: http, port: 8080, targetPort: http}]
---
# Only the gateway's pods reach the servers.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: only-the-gateway, namespace: mcp-servers}
spec:
  podSelector: {}
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: mcp-gateway}}
          podSelector: {matchLabels: {app.kubernetes.io/name: mcp-gateway}}
---
apiVersion: v1
kind: Namespace
metadata: {name: agents}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: demo-agent, namespace: agents}
```

<!-- ci: run -->
```bash
kubectl apply -f ~/mcp/cluster.yaml
kubectl -n mcp-servers rollout status deploy/echo --timeout=5m
```

## 7. The gateway

**The gateway's image** is the one the Open Build Service builds from
the gateway's packages, published at
`registry.opensuse.org/home/sdrahn/testing/containerfile/sdrahn/mcp-gateway`.
That is a test project, which suits a demo. The cluster pulls the image
itself in this step.

**The certificate and the CA.** The gateway's listener uses the demo's
certificate. The gateway must also trust the demo CA when it talks to
Keycloak: it fetches Keycloak's keys, and the console signs people in
there. The CA goes into a Secret, which the chart mounts for the
gateway, and the values name it as Keycloak's `ca_file`. The gateway
trusts it for Keycloak only, besides the CAs of its image. Run again,
these commands replace the Secrets, as the one in step 5 does; a
certificate made anew in step 4 needs them run again, and
`kubectl -n mcp-gateway rollout restart deploy/mcp-gateway`.

<!-- ci: run -->
```bash
cd ~/mcp
kubectl create namespace mcp-gateway --dry-run=client -o yaml | kubectl apply -f -
kubectl -n mcp-gateway create secret tls mcp-gateway-tls --cert tls.crt --key tls.key --dry-run=client -o yaml | kubectl apply -f -
kubectl -n mcp-gateway create secret generic mcp-gateway-ca --from-file=ca.crt=ca.pem --dry-run=client -o yaml | kubectl apply -f -
```

**The values** for the gateway's Helm chart:

- the image;
- the CA's Secret, mounted at `/etc/mcp-gateway/secrets/mcp-gateway-ca`;
- the two identity providers, in `http.issuers`. Keycloak, for people,
  comes first, with the demo CA as its `ca_file`: the first is the one
  people sign in with. The chart adds the cluster's ServiceAccount
  tokens, for agents, after it;
- the console's client and the approval timeout;
- the Service on port 9443;
- the two servers;
- the role data. The agent may call `echo`. It may call `echo-stdio`
  only with an operator's approval. The group `ops` decides.

<!-- ci: file -->
```yaml
# ~/mcp/values.yaml
image:
  repository: registry.opensuse.org/home/sdrahn/testing/containerfile/sdrahn/mcp-gateway
  tag: 2.2.0
secrets:
  # The demo CA, at /etc/mcp-gateway/secrets/mcp-gateway-ca/ca.crt.
  - name: mcp-gateway-ca
config:
  http:
    # No http.issuer and no scopes of the chart's defaults: the issuers
    # below, the first of them the one people sign in with.
    issuer: null
    scopes: null
    issuers:
      # Keycloak, trusted with the demo CA; its tokens carry the scope mcp.
      - issuer: https://k3s-host.example.com:9444/realms/mcp
        ca_file: /etc/mcp-gateway/secrets/mcp-gateway-ca/ca.crt
        scopes: [mcp]
    # The URL agents use, ending in /mcp.
    audience: https://k3s-host.example.com:9443/mcp
  approvals:
    page:
      client_id: mcp-gateway-console
  # Long enough to sign in and decide by hand.
  approval_timeout: 10m
service:
  # ServiceLB: port 9443 of the node, which the pod publishes.
  type: LoadBalancer
  port: 9443
servers:
  echo:
    name: echo
    url: http://echo.mcp-servers.svc:8080/mcp
  # The same server, speaking stdio: the gateway starts a pod for each
  # agent in the namespace mcp-instances.
  echo-stdio:
    name: echo-stdio
    command: [/usr/bin/echo-server, -stdio]
    image: localhost/mcp-echo:1
rbac:
  version: 1
  roles:
    demo:
      permissions:
        - {server: echo, tool: echo}
        # An agent cannot open a link: the call waits while an operator
        # decides in the console (oob).
        - {server: echo-stdio, tool: echo, require_approval: true, approval_channel: oob}
  bindings:
    users:
      "k8s:system:serviceaccount:agents:demo-agent": [demo]
    groups: {}
  # Who decides: Keycloak's group ops (alice). Demo: everything.
  approvers:
    default: ["remote-group:ops"]
```

<!-- ci: run -->
```bash
helm -n mcp-gateway upgrade --install mcp-gateway \
    ~/mcp/mcp-gateway-2.2.0/deploy/helm/mcp-gateway -f ~/mcp/values.yaml
kubectl -n mcp-gateway rollout status deploy/mcp-gateway --timeout=10m
kubectl -n mcp-gateway get pods,svc
```

**Check it.** The gateway runs its own checks: the policy engine, the
listener's certificate, both identity providers and their keys, the
approval page's client, the servers, the state volume and the instances'
namespace. None of them fails:

<!-- ci: run doctor -->
```bash
kubectl -n mcp-gateway exec deploy/mcp-gateway -c gateway -- \
    mcp-gateway-admin doctor --config /etc/mcp-gateway/config/gateway.yaml
```

## 8. The agent's first call

The agent's credential is a token of its ServiceAccount, for the
gateway's audience `mcp-gateway`. A program in a pod gets it as a
projected volume. Here, `kubectl create token` makes one by hand.

The calls are MCP over HTTP: `initialize`, then `tools/list` and
`tools/call` in the session that it opens. A small file of shell
functions plays the agent: `mcp` sends one request and prints the
answer, and `session` reads the session's ID from the answer's headers.
Source it in each shell that acts as the agent:

<!-- ci: file -->
```bash
# ~/mcp/agent.sh: source it in each shell that acts as the agent
export KUBECONFIG=~/.kube/config
token=$(kubectl -n agents create token demo-agent --audience mcp-gateway --duration 30m)
mcp() {   # mcp SERVER BODY [SESSION]: one request; the answer on stdout
    curl -sS --cacert ~/mcp/ca.pem --resolve k3s-host.example.com:9443:127.0.0.1 \
        -D ~/mcp/headers-$1 -H "Authorization: Bearer $token" \
        -H 'Content-Type: application/json' -H 'Accept: application/json' \
        ${3:+-H "Mcp-Session-Id: $3" -H "MCP-Protocol-Version: 2025-06-18"} \
        -d "$2" "https://k3s-host.example.com:9443/mcp/$1"
    echo
}
session() {   # session SERVER: the session ID of the last answer from SERVER
    tr -d '\r' <~/mcp/headers-$1 | sed -n 's/^[Mm]cp-[Ss]ession-[Ii]d: //p'
}
init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"demo"}}}'
```

<!-- ci: run first-call -->
```bash
source ~/mcp/agent.sh
mcp echo "$init"
s=$(session echo)
mcp echo '{"jsonrpc":"2.0","method":"notifications/initialized"}' "$s"
mcp echo '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' "$s"
mcp echo '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}' "$s"
```

- `initialize` answers with `serverInfo`, so the gateway took the token.
- `tools/list` lists `echo`.
- `tools/call` answers with `echo: hello (call 1)`.

The gateway's audit record of each decision names the agent:

<!-- ci: run audit -->
```bash
kubectl -n mcp-gateway logs deploy/mcp-gateway -c gateway | grep 'serviceaccount:agents:demo-agent' | tail -3
```

What it may not do, it cannot. A token for another audience gets `401`:

<!-- ci: run refused -->
```bash
other=$(kubectl -n agents create token demo-agent --duration 10m)
curl -sS -o /dev/null -w '%{http_code}\n' --cacert ~/mcp/ca.pem --resolve k3s-host.example.com:9443:127.0.0.1 \
    -H "Authorization: Bearer $other" -H 'Content-Type: application/json' -H 'Accept: application/json' \
    -d "$init" https://k3s-host.example.com:9443/mcp/echo
```

## 9. A call that needs an operator's approval

`echo-stdio` is the same server, speaking stdio. The gateway starts it
in a pod of its own for each agent, in the namespace `mcp-instances`. The
role data lets the agent call it only with an operator's approval. Run
the call in a second shell on the host. It waits for the decision:

<!-- ci: background approval -->
```bash
source ~/mcp/agent.sh
mcp echo-stdio "$init"
s=$(session echo-stdio)
mcp echo-stdio '{"jsonrpc":"2.0","method":"notifications/initialized"}' "$s"
mcp echo-stdio '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"text":"approved by alice"}}}' "$s"
```

Meanwhile, in the first shell, the server's pod is running:

```bash
kubectl -n mcp-instances get pods
```

## 10. The console: sign in as an operator and approve

**Your browser** needs the host's name and the demo CA:

1. If your DNS does not know `k3s-host.example.com`, add it to the
   `/etc/hosts` of the computer whose browser you use:
   `192.0.2.10 k3s-host.example.com`.
2. Import `~/mcp/ca.pem` from the host into the browser's certificate
   authorities, trusted for websites. Without it, the browser warns
   about the certificates of both the gateway and Keycloak.

**Sign in and decide:**

1. Open `https://k3s-host.example.com:9443/console/`. The console sends
   you to Keycloak.
2. Sign in as `alice` with the password `demo-alice`. Keycloak sends you
   back to the console, signed in as alice of the group `ops`.
3. Under *Approvals*, the agent's call to `echo-stdio/echo` waits, with
   its arguments. Open it with *Decide*, choose *Approve* for this call
   (*once*), and confirm.

In the second shell, the call returns with
`echo: approved by alice (call 1)`. The
gateway's audit records name the sign-in and the approval, with who
gave it:

<!-- ci: run approved -->
```bash
kubectl -n mcp-gateway logs deploy/mcp-gateway -c gateway | grep -E '"event":"mcp-(approver-sign-in|approval)"' | tail -3
```

The console also shows the gateway's status, the servers and the
running instances, the sessions, the doctor's checks, and the policy,
with a what-if for any principal.

That is the whole demo.

## Day to day

| Task | How |
|---|---|
| Change servers or role data | Edit `values.yaml`, then run step 7's `helm upgrade` again. The gateway reloads them in place. A change under `config` restarts its pod |
| Logs and audit | `kubectl -n mcp-gateway logs deploy/mcp-gateway -c gateway` (decisions, approvals, sign-ins; `-c opa` for OPA's decisions). Keycloak: `kubectl -n keycloak logs deploy/keycloak`. k3s: `journalctl -u k3s-server.service` |
| Another user in Keycloak | Keycloak's admin console, `https://k3s-host.example.com:9444/admin/` (`admin`, `demo-admin`), realm `mcp`. Changes there are lost when Keycloak's pod restarts: add lasting ones to the realm in `keycloak.yaml` |
| Stop and start | `systemctl stop k3s-server.service`, `systemctl start k3s-server.service`. It starts at boot. On SL Micro, the cluster comes back after the reboot that applies a `transactional-update`: the volume is below `/var`, outside the snapshots |
| Remove it all | `systemctl stop k3s-server.service k3s-pod.service`, remove the four files from `/etc/containers/systemd`, `systemctl daemon-reload`, `podman volume rm k3s-data`, `podman network rm k3s`, and `rm -r ~/mcp` |

## When something does not work

| You see | Look at |
|---|---|
| `A dependency job for k3s-server.service failed` | `systemctl status k3s-pod.service` and `journalctl -u k3s-pod.service`. `podman pod start` fails with status 125 when a port it publishes is taken; `ss -ltnp \| grep -E ':(6443\|9443\|9444)\b'` names the program that holds it |
| `k3s.pod` changed, but `podman pod inspect k3s` shows the old ports or name | `systemctl daemon-reload`, then `systemctl restart k3s-pod.service`. `/usr/lib/systemd/system-generators/podman-system-generator --dryrun` shows the `podman pod create` line that Quadlet makes from the file: a line it does not understand is missing there |
| `kubectl get nodes` lists a second node, `NotReady` | the pod ran under another host name before (`systemd-k3s`, when Quadlet did not read `PodName` and `PodmanArgs` from `k3s.pod`): `kubectl delete node systemd-k3s` |
| `k3s-server.service` fails at once | `journalctl -u k3s-server.service`. `kubelet is configured to not run on a host using cgroup v1`: see cgroup v2 in step 1 |
| The node stays `NotReady`, or pods stay `ContainerCreating` | `kubectl describe pod -n kube-system <pod>`: an image that does not pull (the host's proxy or registry access), or a kernel module that `podman logs k3s-server` names. Add the module to `/etc/modules-load.d/k3s.conf` |
| `kubectl`: connection refused | `podman ps --pod`: the pod publishes 6443, and the kubeconfig names `127.0.0.1:6443`. In a new shell: `export KUBECONFIG=~/.kube/config` |
| Keycloak's pod is not ready | `kubectl -n keycloak logs deploy/keycloak`: the certificate's Secret `keycloak-tls` (step 5), or the realm's JSON |
| The gateway's pod is not ready | `kubectl -n mcp-gateway logs deploy/mcp-gateway`, with `-c policy-render`, `-c opa` and `-c gateway`. The gateway names a configuration it refuses |
| The doctor: Keycloak's keys cannot be fetched, `no such host` or `server misbehaving` | the host's name in CoreDNS (step 4): `kubectl -n kube-system get configmap coredns-custom -o yaml` must name the host's name twice and the pod's address `10.89.10.10`; after a change, `kubectl -n kube-system rollout restart deploy/coredns` |
| The doctor: `the certificate does not name` the host | the Secret `mcp-gateway-tls` holds another certificate, such as one of an earlier try: `kubectl -n mcp-gateway get secret mcp-gateway-tls -o jsonpath='{.data.tls\.crt}' \| base64 -d \| openssl x509 -noout -ext subjectAltName`. Run step 7's Secret commands again, then restart the gateway |
| The doctor or the console: `x509: certificate signed by unknown authority` | the Secret `mcp-gateway-ca` (step 7) must hold `ca.pem` of step 4, and Keycloak's `ca_file` in `values.yaml` must name it |
| `EXTERNAL-IP` stays `<pending>` | `kubectl -n kube-system get pods \| grep svclb`: another Service holds the port (Traefik, if `--disable=traefik` was left out) |
| On the host, `curl` to the host's own address and port 9443 or 9444 times out, while `127.0.0.1` answers | the host's address is on a bridge (`br0`): Podman's port rules do not answer the host there. Other computers reach that address: use `127.0.0.1` on the host, as the tutorial does |
| Ports 9443 or 9444 unreachable from other computers | firewalld (step 1). After `firewall-cmd --reload`, Podman's port rules may be gone: `systemctl restart k3s-pod.service` |
| `401` for the agent | the token's audience (`--audience mcp-gateway`) |
| The call to `echo-stdio` never shows in the console | `kubectl -n mcp-instances get pods` and `describe pod`; the console shows only what the signed-in user may decide (alice is in `ops`) |
| Keycloak: `Invalid parameter: redirect_uri` | the console's URL: the realm's client allows `https://k3s-host.example.com:9443/approvals/callback` only |
| The console: `The gateway cannot reach its identity provider` | the doctor's identity provider check, then the two rows on the doctor above |
