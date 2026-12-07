# Turn off what this box should not do

The box is a firewall on a server that has its own network, or it is an appliance that must never serve DHCP, and you want that to be a property of the box, not something an operator could change on a Friday.

You need root on the box. This is not done from `einheit-f` or the console, on purpose.

## A host firewall

```
# cat > /etc/f/features.yaml <<'EOF'
profile: host
EOF
# f-sysconf features
  interfaces      off  profile   ...
  zones           on   profile   ...
  dhcp            off  profile   ...
  policy-edit     on   profile   ...
profile host (/etc/f/features.yaml); off: interfaces, vlans, identity, dhcp, dns, ntp, log-forwarding
```

`f-sysconf features` exits 0 when the file is good and `system.yaml` agrees with it. Then start a new shell:

```
$ einheit-f show features
$ einheit-f help
```

`set address`, `set dhcp` and the rest are not in `help` any more. Typing one says why:

```
$ einheit-f set dhcp lan 10.9.0.100-10.9.0.200
error: DHCP is turned off on this box (/etc/f/features.yaml, profile host)
```

## One thing off on an appliance

```yaml
# /etc/f/features.yaml
features:
  dhcp: off
```

With no `profile:` the rest is the appliance. If DHCP was being served, take its block out of `/etc/f/system.yaml` with an editor (the `no dhcp` command went away with the feature) and apply:

```
$ einheit-f check system
$ einheit-f apply system confirmed
```

Until you do, `f-confd` has already stopped the server, and it refuses every apply with `FT010` and the line of the block.

## A host that still serves DHCP on a lab port

```yaml
# /etc/f/features.yaml
profile: host
features:
  interfaces: on
  dhcp: on
```

A profile is a starting point. `interfaces: on` is needed with it, because a DHCP server needs a port f addresses ([system-yaml.md](../reference/system-yaml.md#addressing)).

## Every box of an image

Put the same file at `/usr/share/f/features.yaml` when you build the image. A box with no `/etc/f/features.yaml` uses it, and one that has its own uses only its own.

## If it does not do what you expected

- `einheit-f show features` says which file was read and, for each feature, whether the profile, an override or the default decided it.
- A mistake in the file turns every optional feature off and is printed by every `einheit-f` command, with its line. `f-sysconf features` before you log out avoids that.
- `show features` also lists what `system.yaml` still configures against the switches.

The web console is not held to the switches yet. Its forms for the system configuration are still shown, and what they stage is refused when it is applied; its policy pages still edit the policy with `policy-edit` off.

The whole table, and what each feature gates, is in [reference/features.md](../reference/features.md).
