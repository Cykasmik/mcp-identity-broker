# Runbook: deploy the broker next to LibreChat on OpenShift

Follow the steps in order. Each step ends with a **Check**. Do not start the next step until the
check passes. If a check fails, look the symptom up in [If something goes wrong](#if-something-goes-wrong).
If it isn't there, stop and report the exact command and output to a human.

## Rules

1. **Never invent a value.** Every `<PLACEHOLDER>` below comes from the human or from a file they
   point you to. If you don't know one, ask. Do not guess hostnames, issuers or client ids.
2. **Never write a secret into a file in git.** Secrets go into OpenShift with `oc create secret`
   only.
3. **Never turn a protection off on your own.** Settings marked *relaxes security* need a human's
   OK first.
4. **Don't change the broker's code** to get a deploy working. Change config only.
5. Run commands exactly as written, with the placeholders replaced.

## Values to collect first

Ask the human for each of these and write the answers down before you start.

| Placeholder | What it is | Example |
|---|---|---|
| `<NAMESPACE>` | OpenShift project where LibreChat runs | `librechat` |
| `<CHAT_HOST>` | Hostname people open LibreChat on | `chat.apps.example.com` |
| `<BROKER_HOST>` | Hostname for the broker's Route (new, under the cluster's apps domain) | `broker.apps.example.com` |
| `<ISSUER>` | LibreChat's `OPENID_ISSUER` (from LibreChat's env/secret), without a trailing slash | `https://sso.example.com/realms/main` |
| `<CLIENT_ID>` | LibreChat's `OPENID_CLIENT_ID` | `librechat` |
| `<MIRROR>` | Image registry the cluster pulls from | `mirror.example.com/ai` |
| `<OVERLAY_DIR>` | Folder holding LibreChat's `kustomization.yaml` | `~/gitops/librechat/overlays/prod` |
| `<LIBRECHAT_LABEL>` | Label on LibreChat's pods: `oc get pods -n <NAMESPACE> --show-labels` | `app.kubernetes.io/name=librechat` |

Also needed:

- `oc` logged in to the cluster: `oc whoami` prints a user.
- LibreChat **v0.8.8 or later**, signing people in with OpenID Connect.
- On a machine with internet (or with mirrors), `podman` to build the image.

---

## Step 1: Build and push the image

There is no published image. Build it from this repo. The build context is the
`mcp-identity-broker/` folder (it holds the `Dockerfile`).

With internet:

```bash
cd mcp-identity-broker
podman build -t <MIRROR>/mcp-identity-broker:0.5.0 .
podman push <MIRROR>/mcp-identity-broker:0.5.0
```

Inside a disconnected network, point the build at your mirrors (ask the human for the three URLs):

```bash
podman build -t <MIRROR>/mcp-identity-broker:0.5.0 \
  --build-arg BUILDER_IMAGE=<mirror of registry.access.redhat.com/ubi9/nodejs-22> \
  --build-arg RUNTIME_IMAGE=<mirror of registry.access.redhat.com/ubi9/nodejs-22-minimal> \
  --build-arg NPM_REGISTRY=<npm mirror URL> \
  .
podman push <MIRROR>/mcp-identity-broker:0.5.0
```

**Check:** `podman push` ends without an error, and `podman image inspect <MIRROR>/mcp-identity-broker:0.5.0` prints JSON.

## Step 2: Copy the manifests next to LibreChat's

Copy this repo's `deploy/base` folder into the LibreChat overlay repo:

```bash
cp -r deploy/base <OVERLAY_DIR>/broker-base
```

**Check:** `ls <OVERLAY_DIR>/broker-base` lists `kustomization.yaml deployment.yaml service.yaml route.yaml pvc.yaml networkpolicy.yaml apps.yaml`.

## Step 3: Write the broker's `apps.yaml`

`apps.yaml` lists the apps the broker can read for people. Create `<OVERLAY_DIR>/broker-apps.yaml`.

- **First, check the apps with appcheck** (in the `appcheck/` folder, or
  [Cykasmik/appcheck](https://github.com/Cykasmik/appcheck)). Follow its
  [RUNBOOK.md](https://github.com/Cykasmik/appcheck/blob/main/RUNBOOK.md). A person with access to
  the apps runs it with their own certificate. It writes `apps.draft-<time>.yaml`: copy the entries
  for the apps it marked usable into `broker-apps.yaml`, and add `publicUrl` and `relay` as below.
- If the human gave you app details another way, write them using the reference in
  [`mcp-identity-broker/README.md`](mcp-identity-broker/README.md#appsyaml-reference).
- If not, start with the placeholder from `broker-base/apps.yaml` and change only the two hostnames:

```yaml
publicUrl: https://<BROKER_HOST>
relay:
  allowedOrigins: [https://<CHAT_HOST>]
apps:
  wiki:
    title: Team wiki
    strategy: user-token
    baseUrl: https://wiki.example.com
    token: { from: X-Wiki-Token }
    search: { path: "/rest/api/search?cql={cql}", cqlTemplate: 'text ~ "{query}"' }
    fetch: { path: "/rest/api/content/{id}?expand=body.storage" }
```

**Check:** the file parses as YAML: `python3 -c 'import yaml,sys; yaml.safe_load(open(sys.argv[1]))' <OVERLAY_DIR>/broker-apps.yaml` prints nothing.

## Step 4: Add the broker to LibreChat's overlay

Edit `<OVERLAY_DIR>/kustomization.yaml`. **Add** these entries to the sections that already exist
(don't replace what's there). Create a section only if it's missing.

```yaml
resources:
  - broker-base

images:
  - name: mcp-identity-broker
    newName: <MIRROR>/mcp-identity-broker
    newTag: "0.5.0"

configMapGenerator:
  - name: mcp-identity-broker-config
    behavior: replace
    files:
      - apps.yaml=broker-apps.yaml
  - name: mcp-identity-broker-env
    behavior: merge
    literals:
      - BROKER_PUBLIC_URL=https://<BROKER_HOST>
      - OIDC_ISSUER=<ISSUER>
      - OIDC_CLIENT_ID=<CLIENT_ID>
      - BROKER_RESOURCE=https://<BROKER_HOST>/mcp
      - RELAY_ALLOWED_ORIGINS=https://<CHAT_HOST>

patches:
  - target: { kind: Route, name: mcp-identity-broker }
    patch: |-
      - op: replace
        path: /spec/host
        value: <BROKER_HOST>
  - target: { kind: NetworkPolicy, name: mcp-identity-broker }
    patch: |-
      - op: replace
        path: /spec/ingress/0/from/1/podSelector/matchLabels
        value: { app.kubernetes.io/name: librechat }
```

In the last line, put `<LIBRECHAT_LABEL>` with `=` changed to `: `. For example `app=librechat-api`
becomes `{ app: librechat-api }`.

**Check:** `oc kustomize <OVERLAY_DIR> | grep -E 'host: |image: .*mcp-identity-broker|OIDC_ISSUER'`
shows `<BROKER_HOST>`, `<MIRROR>/mcp-identity-broker:0.5.0` and `<ISSUER>`. No `example.com`
hostnames are left: `oc kustomize <OVERLAY_DIR> | grep -n 'apps.example.com\|sso.example.com'` prints nothing.

## Step 5: Create the secret

The broker needs LibreChat's `JWT_SECRET` (the **same** value LibreChat uses) and a new random
vault key. Find LibreChat's value. It's usually in a Secret: `oc get secret -n <NAMESPACE>`, then
`oc extract secret/<name> -n <NAMESPACE> --keys=JWT_SECRET --to=-`.

```bash
oc create secret generic mcp-identity-broker-secrets -n <NAMESPACE> \
  --from-literal=JWT_SECRET='<LibreChat JWT_SECRET>' \
  --from-literal=BROKER_VAULT_KEY="$(openssl rand -base64 48)"
```

If `apps.yaml` names other secrets (`clientSecretEnv`, `keyEnv`, `usernameEnv`, ...), add each one
as another `--from-literal=NAME=value`, with values from the human.

**Check:** `oc get secret mcp-identity-broker-secrets -n <NAMESPACE> -o jsonpath='{.data}' | python3 -c 'import json,sys; print(sorted(json.load(sys.stdin)))'` lists `BROKER_VAULT_KEY` and `JWT_SECRET`.

## Step 6 (only if the IdP or apps use an internal CA): trust it

Skip this step if `curl -sS <ISSUER>/.well-known/openid-configuration` from inside the cluster works
without certificate errors.

To trust the cluster's CAs:

```bash
oc create configmap mcp-identity-broker-ca -n <NAMESPACE>
oc label configmap mcp-identity-broker-ca -n <NAMESPACE> config.openshift.io/inject-trusted-cabundle=true
```

**Check:** `oc get configmap mcp-identity-broker-ca -n <NAMESPACE> -o jsonpath='{.data}' | head -c 100` shows `ca-bundle.crt`.

## Step 7: Deploy

Use whatever the human normally uses to apply this overlay (Argo CD sync, or):

```bash
oc apply -k <OVERLAY_DIR>
oc rollout status deployment/mcp-identity-broker -n <NAMESPACE> --timeout=180s
```

**Check:** all of these pass.

```bash
oc logs deployment/mcp-identity-broker -n <NAMESPACE> | grep '"event":"started"'   # one line
curl -sS https://<BROKER_HOST>/healthz                                                # {"ok":true,...}
curl -sS https://<BROKER_HOST>/readyz                                                 # {"ready":true}
curl -sS -o /dev/null -w '%{http_code}\n' -X POST https://<BROKER_HOST>/mcp           # 401 (correct: no token)
```

Then read the warnings: `oc logs deployment/mcp-identity-broker -n <NAMESPACE> | grep -E '"level":"(warn|error)"'`.
`security-relaxed` lines are allowed but must be shown to the human. `vault-ephemeral` or
`store-not-writable` means step 5 or the volume is wrong.

## Step 8: Make the IdP put the broker in LibreChat's token

Because `BROKER_RESOURCE` is set, the broker only accepts tokens whose audience (`aud`) includes
`https://<BROKER_HOST>/mcp`. **A human with IdP admin rights does this.** Give them this text:

> On LibreChat's OIDC client (`<CLIENT_ID>`), add `https://<BROKER_HOST>/mcp` to the access
> token's audience. Keycloak: Clients → `<CLIENT_ID>` → Client scopes → dedicated scope → Add mapper
> → By configuration → **Audience** → *Included Custom Audience* = `https://<BROKER_HOST>/mcp`,
> *Add to access token* on. Also make sure the token has `email` and `email_verified: true`.

**Check:** the human confirms it's done. Sign out of LibreChat and back in after this (old tokens
don't have the new audience).

## Step 9: Connect LibreChat to the broker

1. In LibreChat's environment (its ConfigMap or Secret), set `OPENID_REUSE_TOKENS=true`.
2. In `librechat.yaml`, add under `mcpServers:` (keep existing entries):

```yaml
  identity-broker:
    type: streamable-http
    url: http://mcp-identity-broker.<NAMESPACE>.svc:8080/mcp
    headers:
      Authorization: "Bearer {{LIBRECHAT_OPENID_ACCESS_TOKEN}}"
      X-User-Id: "{{LIBRECHAT_USER_ID}}"
    serverInstructions: true
    timeout: 120000
```

3. Allow LibreChat to reach that internal address. In `librechat.yaml`:
   - If `mcpSettings.allowedDomains` already exists, add one line `- "mcp-identity-broker.<NAMESPACE>.svc"`.
   - If it doesn't exist, **ask the human first**: adding `allowedDomains` turns it into a strict
     list, so every other MCP server LibreChat uses must be listed too. Show them the list of
     `mcpServers` hosts and add them all plus the broker.

4. Restart LibreChat: `oc rollout restart deployment/<librechat deployment> -n <NAMESPACE>` and
   `oc rollout status deployment/<librechat deployment> -n <NAMESPACE>`.

**Check:** a human signs in to `https://<CHAT_HOST>`, opens the MCP / tools menu, sees
**identity-broker**, and asks the model to search one of the apps. The broker log shows the call:
`oc logs deployment/mcp-identity-broker -n <NAMESPACE> --since=5m | grep -v healthz`.
The first call for an app shows a consent dialog in LibreChat; that's expected.

## Step 10 (only for apps with `strategy: pki-relay`): load the page agent

Apps that use people's browser certificates or Windows login need a script on the LibreChat page.
**This step is untested in a real deployment. Tell the human before doing it.** In the reverse
proxy in front of LibreChat (nginx example), add:

```nginx
proxy_set_header Accept-Encoding "";
sub_filter_once on;
sub_filter '</head>' '<script src="https://<BROKER_HOST>/agent/relay-agent.js" data-broker="wss://<BROKER_HOST>/relay" defer></script></head>';
```

If LibreChat sends a `Content-Security-Policy` header, add `https://<BROKER_HOST>` to `script-src`
and `wss://<BROKER_HOST>` to `connect-src`.

**Check:** in the browser's dev tools on `https://<CHAT_HOST>`, the Network tab shows
`relay-agent.js` (200) and a WebSocket to `/relay` that stays open.

---

## If something goes wrong

Find the error with `oc logs deployment/mcp-identity-broker -n <NAMESPACE>` and
`oc describe pod -l app.kubernetes.io/name=mcp-identity-broker -n <NAMESPACE>`.

| Symptom | Cause | Fix |
|---|---|---|
| `ImagePullBackOff` | Wrong image name, or the cluster can't pull from `<MIRROR>` | Compare `oc get deploy mcp-identity-broker -o jsonpath='{..image}'` with step 1's tag. Ask the human about pull secrets |
| `CrashLoopBackOff`, log says `apps.yaml is invalid` or `app '<name>' ...` | Mistake in `broker-apps.yaml` | Fix the line the error names, re-run step 7 |
| Pod `Pending`, PVC `Pending` | No default StorageClass | Ask the human which StorageClass to use; patch `pvc.yaml` `spec.storageClassName` |
| `/readyz` 503 with `problems`, or `store-not-writable` | Data volume not writable | `oc describe pvc mcp-identity-broker-data`; ask the human |
| `vault-ephemeral` warning | Secret missing `BROKER_VAULT_KEY`, or secret not found | Redo step 5, then `oc rollout restart deployment/mcp-identity-broker` |
| `curl` to `<BROKER_HOST>` fails or 503 | Route host wrong, or pod not ready | `oc get route mcp-identity-broker -o jsonpath='{.spec.host}'`; check `/readyz` from the pod: `oc exec deploy/mcp-identity-broker -- node -e "fetch('http://localhost:8080/readyz').then(r=>r.text()).then(console.log)"` |
| `mcp-unauthenticated` with `no discovery document` or certificate errors | Broker can't reach or doesn't trust the IdP | Check `<ISSUER>` exactly matches LibreChat's. Do step 6. Check egress NetworkPolicies allow the IdP |
| `mcp-unauthenticated` with `issuer mismatch` | `OIDC_ISSUER` differs from the token's `iss` (often a trailing slash) | Set `OIDC_ISSUER` to the discovery document's `issuer` value exactly |
| `mcp-unauthenticated` mentioning audience / `aud` | Step 8 not done, or old token | Do step 8, sign out and in again |
| `mcp-unauthenticated` mentioning `azp` / client | `OIDC_CLIENT_ID` wrong | Use LibreChat's `OPENID_CLIENT_ID` |
| `mcp-unauthenticated` mentioning `email_verified` | IdP doesn't send `email_verified` (ADFS and other older IdPs) | *Relaxes security*: ask the human, then add `OIDC_EMAIL_VERIFIED=if-present` to the env literals |
| `mcp-unauthenticated` with no token at all | LibreChat isn't sending the token | Check `OPENID_REUSE_TOKENS=true` and LibreChat version ≥ 0.8.8 |
| LibreChat log says the MCP server's domain/address is not allowed | Missing `allowedDomains` entry | Step 9.3 |
| LibreChat can't connect, broker log shows nothing | NetworkPolicy blocks LibreChat | Check `<LIBRECHAT_LABEL>` in the step 4 patch matches `oc get pods --show-labels` |
| Relay WebSocket closes after 30 s | Route timeout annotation missing | `oc get route mcp-identity-broker -o yaml \| grep timeout` should show `1h` |
| Relay WebSocket closes with 4401 | Wrong `JWT_SECRET`, or origin not allowed | `JWT_SECRET` must equal LibreChat's; `RELAY_ALLOWED_ORIGINS` must be `https://<CHAT_HOST>` exactly |

## Undo

First remove the step 4 entries from the overlay and the step 9 entries from `librechat.yaml`,
apply the overlay and restart LibreChat. Then delete the broker's objects by name. **Ask the human
before the PVC line**: it erases saved app connections and consents.

```bash
oc delete deployment,service,route,networkpolicy mcp-identity-broker -n <NAMESPACE>
oc get configmap -n <NAMESPACE> -o name | grep '/mcp-identity-broker-' | xargs -r oc delete -n <NAMESPACE>
oc delete secret mcp-identity-broker-secrets -n <NAMESPACE>
oc delete pvc mcp-identity-broker-data -n <NAMESPACE>
```

Do not delete by the `app.kubernetes.io/part-of=librechat` label: LibreChat's own objects carry it too.
