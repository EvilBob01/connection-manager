# Trying the idea with tmux

A small Debian VM that keeps terminals running with tmux, to try that part of the hub in
[hub-design.md](hub-design.md) before the program exists. This is a trial for one person, not how the hub will be
installed: here you log in over SSH, while the hub will have its own accounts and connection.

The commands are for Proxmox. Check each result.

Replace what is in capitals, and agree the values with the owner before creating anything. This repository is
public: do not write real addresses, host names or keys into it. Never put the hub on, or connect it to, a
production system without the owner's approval.

| | |
|---|---|
| `VMID` | a free number: `pvesh get /cluster/nextid` |
| `STORAGE` | from `pvesm status`, often `local-lvm` |
| `BRIDGE` | the network bridge, often `vmbr0` |
| `USER` | login name on the hub |
| `ADDRESS/BITS`, `GATEWAY` | a free fixed address, such as `192.0.2.50/24`, and the router |

## 1. Create the VM

On the Proxmox host, as root. Put the public SSH keys that may log in, one per line, in `/root/hub-keys.pub`.

```
cd /root
wget https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2
wget https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS
sha512sum -c SHA512SUMS --ignore-missing      # must end with OK

qm create VMID --name hub --memory 1024 --cores 1 --ostype l26 --net0 virtio,bridge=BRIDGE --scsihw virtio-scsi-single --onboot 1
qm set VMID --scsi0 STORAGE:0,import-from=/root/debian-13-genericcloud-amd64.qcow2
qm set VMID --ide2 STORAGE:cloudinit --boot order=scsi0 --serial0 socket --vga serial0
qm set VMID --ciuser USER --sshkeys /root/hub-keys.pub --ipconfig0 ip=ADDRESS/BITS,gw=GATEWAY
qm disk resize VMID scsi0 10G
qm start VMID
```

`import-from` needs Proxmox VE 7.2 or later (`pveversion`).

## 2. Prepare it

Log in with `ssh USER@ADDRESS` after about a minute, then:

```
sudo apt update
sudo apt install tmux unattended-upgrades
sudo loginctl enable-linger $USER      # programs keep running after logout
sudo sshd -T | grep -i passwordauth    # should say no
```

- Add the hub to the VPN the devices use. Do not forward its SSH port on the router.
- Backups of the VM will hold its SSH keys: keep them private.

## 3. One key per device

So that a lost device can be removed by deleting one line from `~/.ssh/authorized_keys` on the hub. For the phone:
`ssh-keygen -t ed25519 -f hub-phone` with a passphrase, add `hub-phone.pub` to that file, copy `hub-phone` to the
phone, add it in the app under *⋮ → SSH keys…*, and delete the copies.

## 4. Try it

In Connection Manager, make an SSH session to the hub with this under *Startup commands*:

```
tmux new-session -A -s main
```

Open it on the desktop, start something, and open it on the phone.

## Done when

- The hub comes back by itself after `qm reboot VMID`.
- Key logins work from the desktop and the phone, and password logins are refused.
- A program started in tmux from one device is still running when the other one opens it.
- Report what did not work, above all key logins from the phone: they have not been tested on a real server.
