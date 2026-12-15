<p align="center">
  <img src="icon.svg" width="82" alt="">
</p>

<h1 align="center">KMIP Server for Cloudron</h1>

<p align="center">Keep the keys for your Synology NAS on a separate server.</p>

<p align="center">
  <a href="https://www.cloudron.io/"><img alt="Cloudron 10.1 or later" src="https://img.shields.io/badge/Cloudron-10.1%2B-2563eb"></a>
  <a href="https://openbao.org/"><img alt="OpenBao" src="https://img.shields.io/badge/Vault-OpenBao-25634d"></a>
  <img alt="Community beta" src="https://img.shields.io/badge/Community-beta-e9bb78">
  <a href="LICENSE"><img alt="Apache 2.0" src="https://img.shields.io/badge/License-Apache%202.0-2563eb"></a>
  <a href="https://www.buymeacoffee.com/jbjardine"><img alt="Buy me a coffee" src="https://img.shields.io/badge/Buy%20Me%20a%20Coffee-FFDD00?logo=buymeacoffee&logoColor=111827"></a>
</p>

I built this because I wanted a Synology NAS to ask a separate machine for its keys at startup, without running another VM just for key management. This app runs on Cloudron. It includes OpenBao, a web dashboard and a guide that shows you which file goes where in DSM.

**Tested on Synology DS425+ with DSM 7.4.1 for KMIP connectivity and certificate renewal.**

![KMIP dashboard with sample NAS devices](docs/images/overview.jpg)

## Before you start

- **Can you reach your backup while the NAS is locked?** Keep an encrypted vault backup somewhere independent of the NAS. A second share on the same NAS has the same dependency.
- **Can the NAS reach Cloudron privately?** The dashboard uses Cloudron sign-in. The KMIP connection uses a separate TCP port and client certificates. Keep that port closed until your network allows only the intended NAS.
- **Do you have a password manager handy?** You’ll save two different recovery items if you use the built-in vault.

## Install on Cloudron

You need Cloudron 10.1 or later. I use 10.2.1.

1. Open **Community Apps** on your Cloudron dashboard and add the URL below.
2. Select **KMIP Server for Cloudron**, choose a domain and restrict access to your account.
3. Leave the KMIP port disabled during setup. Open the dashboard and sign in.

```text
https://raw.githubusercontent.com/jbjardine/kmip-cloudron/main/CloudronVersions.json
```

[Cloudron community app instructions](https://docs.cloudron.io/packaging/publishing/) · [Releases](https://github.com/jbjardine/kmip-cloudron/releases)

<details>
<summary>Install from a clean checkout with the Cloudron CLI</summary>

Use a test Cloudron you administer. Sign in with the [Cloudron CLI](https://docs.cloudron.io/packaging/cli/) and replace the example domain below. Run the command from the folder containing `CloudronManifest.json`.

```sh
cloudron install --location kmip.example.com --port-bindings KMIP_PORT=disabled
```

This example uses the port syntax of CLI 8.4.0. Check the app’s **Location** settings after installation. Keep KMIP disabled and restrict app access to your account before opening the dashboard. The CLI can otherwise apply default port bindings.

For a local Docker build and restart test, see [Testing](#testing).

</details>

## Set up the vault

1. **Open the app.** Sign in as a Cloudron administrator or app operator. Select **Initialize application** and save the administration recovery code.
2. **Choose how to unlock the vault.** For a first test, leave **Automatic unlock** selected.
3. **Save the recovery file.** Keep it separate from the vault backup. Confirm you can retrieve it before continuing.
4. **Choose whether to receive email.** In **Settings → Email alerts**, enter one address, select **Enable alerts**, then **Send test email**. Check your inbox. Cloudron supplies the mail settings.

| Choose | What happens after a restart |
| --- | --- |
| **Automatic unlock** | The built-in vault uses a key on the Cloudron host. Protect the host and keep a separate recovery copy. |
| **Manual unlock** | An administrator unlocks the vault before a NAS can retrieve keys. |
| **Existing OpenBao** | You provide the address, KV v2 mount and access token. Your OpenBao administrator manages recovery. |

## Connect a test NAS

Select **Add NAS**, give it a name and choose **Create the files for me**. The browser generates the private key. Download it before leaving the page. If you already have a certificate signing request, choose **Use an existing CSR (advanced)** and keep the matching private key.

In DSM, open **Control Panel → Security → Certificate → Add**. Import a new certificate and leave the system default unchanged.

| DSM field | File |
| --- | --- |
| Private key | `nas-client-key.pem` or the key you used to create your CSR |
| Certificate | `nas-client-cert.pem` |
| Intermediate certificate | `kmip-ca.pem` |
| Certificate authority in the KMIP tab | The same `kmip-ca.pem` |

1. Under **Certificate → Settings**, assign the new certificate to **KMIP** only.
2. In **Settings → KMIP access**, enter the NAS IP address and select **Enable IP filter**. Use one IPv4 or IPv6 address per line. Saving closes connections outside the list. The dashboard stays accessible. The filter is off by default on new and upgraded installations. Client certificates remain mandatory.
3. Restrict network access to the NAS before enabling the KMIP port in Cloudron. The default is TCP 5696.
4. Under **Security → KMIP**, configure the remote key client using the host and port shown by the app. The hostname must match the server certificate. Check the server identity before selecting **Trust**.
5. Select **Test Connection** in DSM, then **Check NAS connection** in the app. You should see a recent request for that NAS.

If the connection fails, refresh **Settings** and check the last address seen by the KMIP listener. The IP check happens before certificate verification. If you see a shared gateway address, restrict access upstream where the network can still distinguish devices. Keep the firewall in place even with the filter enabled.

**Stop here for a connection test.** Leave the Encryption Key Vault in Storage Manager unchanged. A successful connection confirms that DSM can talk to the server.

![Certificate renewal schedule with sample devices](docs/images/certificates.jpg)

## What renews automatically?

| Certificate | Renewal |
| --- | --- |
| Dashboard HTTPS | Cloudron handles its managed Let’s Encrypt certificates. |
| KMIP server | Automatic by default, starting 30 days before expiry. Open **Certificates** for the schedule or switch to manual renewal. |
| NAS client | Valid for up to one year. Use **Renew certificate** in the app and install the replacement in DSM. Keep the old credential until you verify the new one. |
| Private certificate authority | Created for ten years. Plan a separate trust migration before expiry. |

[Synology’s KMIP guide](https://kb.synology.com/en-global/DSM/help/DSM/AdminCenter/connection_security_kmip) describes the vault reset required after changing the KMIP certificate or remote server. Review that procedure and verify your recovery material before changing a working setup.

The app checks the server certificate at startup and every five minutes, even with email disabled. New connections pick up the replacement without restarting the service. The hostname and authority stay the same. No setting on the NAS is changed. Verify DSM connectivity after a rotation.

### Renew a NAS certificate

1. Save your DSM recovery material. In **Certificates**, choose **Renew** for the NAS. Create the files in the browser or supply your own CSR.
2. Import the replacement as a new certificate. Give it a distinct description in DSM, such as **KMIP 2027**. The two entries can show the same name and expiry date. Use the description to choose the replacement for KMIP. Keep the old certificate available during the transition.
3. Use **Test Connection** in DSM, then **Check new certificate** in the app. A request using the old certificate does not count. After a server restart, repeat this test.
4. Follow the Synology guide above and verify volume access in DSM. Only then choose **Complete renewal** and confirm. You can leave the renewal pending and return later.

If you enable email, the app checks every five minutes and sends reminders at 30 days, 7 days, 24 hours and expiry for certificates still due. It also reports vault problems and missing keys. Monitor Cloudron separately so you can still receive an alert if the entire host goes offline.

## Which recovery item do I need?

| If you need to… | Use… |
| --- | --- |
| Recover administration of this app | The one-time administration code and an eligible Cloudron account |
| Restore the built-in vault on a fresh host | The encrypted app backup, its decryption material and the vault recovery file |
| Recover a locked Synology volume | The recovery material issued by DSM for that volume |

After an app restore, NAS identities are suspended. Review access and re-enroll each device before resuming key requests. See [Backup, restore and recovery](docs/packaging.md#backup-restore-and-recovery).

## Testing

<details>
<summary>Run the demo, tests or container checks</summary>

Use Go 1.26. The [local preview](http://127.0.0.1:18746/) shows sample data. Start it with `go run ./cmd/preview` and stop it with Ctrl+C.

```sh
node internal/webui/test/live.test.cjs
go test -race -count=1 ./...
go vet ./...
```

For the isolated OpenBao tests, put `bao` (tested with 2.7.3), `curl` and `openssl` on your PATH. The script starts its own disposable server on loopback port 18749.

```sh
sh scripts/test-openbao.sh
KMIP_TEST_REAL_BAO=1 go test -race -count=1 -timeout 240s ./internal/vault
```

For the Linux container checks, use Docker with support for amd64. These tests use synthetic clients and publish no ports.

```sh
docker build --platform linux/amd64 -t kmip-cloudron:0.4.3 .
sh scripts/test-image.sh
```

</details>

## Under the hood

- [Protocol](internal/protocol) implements a limited KMIP profile with [OVHcloud kmip-go](https://github.com/ovh/kmip-go). It supports Query, DiscoverVersions, Register, Locate, Get, Activate, ModifyAttribute and GetAttributes for the supported workflows.
- [Device identities](internal/pki) keep access tied to a NAS through certificate rotation. A request already in progress may finish after revocation.
- [Storage](internal/bao) uses [OpenBao KV v2](https://openbao.org/docs/secrets/kv/). The private CA key relies on file permissions. Encrypt backups and protect the host.
- [Packaging and qualification](docs/packaging.md) covers the Cloudron runtime, backup hooks, dependency notices and remaining tests.

This is an independent community project. The project is licensed under [Apache 2.0](LICENSE). See [third-party notices](NOTICE.md).

---

If this project saves you time, [buy me a coffee ☕](https://www.buymeacoffee.com/jbjardine).
