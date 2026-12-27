# Using Pipelock with Pi

Pi reads its global `httpProxy` setting from `~/.pi/agent/settings.json` and sets `HTTP_PROXY` and `HTTPS_PROXY`. When Pipelock opens the named listener below, it applies the `pi` profile to requests arriving there. Other clients can use the same port. The profile alone cannot identify Pi as the caller. See Pi's [proxy setting documentation](https://github.com/earendil-works/pi/blob/v0.85.1/packages/coding-agent/docs/settings.md).

Pi's default provider is Google Gemini. Set `GEMINI_API_KEY`, or store the key under `google` in Pi's auth file. `pipelock pi install` only writes `httpProxy`. It does not log Pi into Gemini.

This setup covers requests that honor the proxy setting. Tools and subprocesses that ignore proxy environment variables need separate network containment.

An offline installer walkthrough lives in [examples/pi-integration](../../examples/pi-integration/). Use `PI_CODING_AGENT_DIR` when testing so you do not write `~/.pi/agent/settings.json`.

## Configure the Pipelock listener

Named agent listeners require Pipelock Pro. Add a listener for Pi to the Pipelock configuration before running the installer:

```yaml
forward_proxy:
  enabled: true

agents:
  pi:
    listeners:
      - "127.0.0.1:18991"
```

Start or restart Pipelock with that configuration. Listener changes require a restart because Pipelock binds those sockets at startup.

`pipelock pi install` compares the settings with this configuration file. It can't prove that Pipelock has an active Pro license or that the listener bound successfully. Confirm the Pi listener in Pipelock's startup output before starting Pi.

## Install

Preview the settings change first. Use the exact host and port from the named profile. Install refuses an address claimed by another profile listener, including a duplicate in the same profile, an equivalent IP spelling or a wildcard on the same port.

It also checks the shared proxy, metrics, kill switch API, scan API and enabled reverse proxy addresses. For unexpired grants, install refuses the host destination of a [loopback service](../configuration.md#declared-loopback-services-containment) even if the service has yet to start. For [published services](../configuration.md#published-services-containment), it checks only the optional host TCP address (`host_listen`). A Unix socket or a port inside the namespace does not reserve a host TCP address.

This offline check compares numeric ports. It cannot resolve hostnames or service names or see addresses supplied through `pipelock run` flags.

If Pi already uses this address, move the conflicting listener or service to a different address, or remove the duplicate entry. To switch Pi to a different address after a completed install, run `pipelock pi remove` before installing the new setting.

```bash
pipelock pi install --config "$PWD/pipelock.yaml" --profile pi \
  --proxy http://127.0.0.1:18991 --dry-run

pipelock pi install --config "$PWD/pipelock.yaml" --profile pi \
  --proxy http://127.0.0.1:18991
```

Restart Pi after the install. The command updates only the global `httpProxy` member and retains Pi's other settings. It uses `PI_CODING_AGENT_DIR` when set, so an overridden Pi configuration directory receives the change.

Install and remove write their reports last. If the command says it completed but could not write its report, check the settings before retrying. The output error does not undo the change.

If you launch Pi with [`pipelock exec`](../cli/exec.md), pass the same address to `--proxy-url`. The launcher sets proxy environment variables. If those name the shared listener, a request can reach it even with a different `httpProxy` saved.

```bash
pipelock exec --config "$PWD/pipelock.yaml" --proxy-url http://127.0.0.1:18991 -- pi
```

Check the [live listener activity](../cli/reload.md) before and after a request. A busy port can include traffic from other clients. To confirm a particular request, match it to a record in the proxy's audit log.

## Remove

The installer records the prior `httpProxy` value beside Pi's settings. Remove restores that value while preserving other changes made after installation:

```bash
pipelock pi remove --dry-run
pipelock pi remove
```

If installation stopped partway through, you can retry it with the same proxy and a valid configuration. To undo it instead, use the two removal commands above. Use the same commands to resume an interrupted removal. Removal works even if the listener now conflicts with another declaration or the configuration file is gone.

If Pi already has the previous proxy setting, removal clears only the interrupted operation's record. If Pi has the installed setting, removal restores the previous one. An incomplete record or a different proxy value stops recovery. Finish an interrupted removal with the same CLI before reinstalling or downgrading. Older versions cannot resume a removal recorded as `removing`.

Keep the Pi settings directory on a local filesystem. Run setup commands one at a time for each directory. A preview reads the files without locking them. Another command can change them before you apply the update. Install and remove check the files again under a lock, then release it before printing the result.

Both commands use an empty `.pipelock-pi.lock` file beside `settings.json`. The file stays there after removal. Its presence alone does not mean a command is running. If another update holds the lock, let it finish and retry. Never delete the file during an update. Older versions and other programs that edit the settings do not share this lock.

On Unix, creating the lock requires a filesystem that supports hard links. Setup prepares the file with owner read and write access before giving it the lock name. An interruption can leave an empty `.pipelock-pi.lock.tmp-*` file, which the next command ignores. If the lock itself is inaccessible, stop setup commands and check its ownership and permissions. Setup leaves existing permissions alone.

An older installation can have a recovery record but no lock file. On Unix its first `pi remove` needs hard links too. A successful preview doesn't test locking. If the platform or filesystem lacks the required support, setup stops before changing the settings or recovery record.

To recover, stop Pi and all setup commands. Use a build that supports file locking. If you need to move the Pi directory, keep the settings and recovery record together, preserve private permissions and choose a local filesystem that supports locking and hard links.

Set `PI_CODING_AGENT_DIR` to the new directory for both Pi and Pipelock. If you start Pi with `--agent-dir`, point it at the same directory. That flag overrides the environment variable. Run the preview and removal commands above before restarting Pi. Removing from a copy leaves the original settings in effect wherever Pi still reads them.
