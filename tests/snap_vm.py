"""Going back in time for real: a fresh Fedora in a virtual machine gets a new kernel and is broken on purpose, goes back, and comes up as on the day before. Also by way of the start menu."""
import json
import subprocess
import sys
import time

sys.path.insert(0, "tests")
import image_vm as vm  # noqa: E402

say = vm.say
BLOCK = "sudo /usr/bin/python3 -I /tmp/block.py "


def copy(m):
    subprocess.run(["scp", "-q", "-i", vm.KEY, "-P", vm.PORT, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "sysnet/block.py", "anna@127.0.0.1:/tmp/block.py"], check=True)


def news(m) -> dict:
    return json.loads(m.ssh("cat /var/lib/sysnet/snapshots.json"))


def restart(m):
    before = m.ssh("cat /proc/sys/kernel/random/boot_id")
    m.ssh("sudo systemctl reboot", check=False, timeout=30)
    end = time.time() + 420
    while time.time() < end:
        m.until("$^", 3)
        try:
            now = m.ssh("cat /proc/sys/kernel/random/boot_id", check=False, timeout=15)
        except subprocess.TimeoutExpired:
            continue
        if now and now != before:
            m.ssh("systemctl is-system-running --wait || true", check=False, timeout=200)
            return copy(m)
    raise RuntimeError("it does not come up again\n" + m.tail(3000))


def state(m) -> str:
    return m.ssh("uname -r; systemctl is-system-running; systemctl --failed --no-legend --plain; getenforce; findmnt -rno SOURCE /; sudo grubby --default-kernel", check=False)


def try_the_box(m):
    """Programs that behave like malware run in the box of an ordinary Fedora, with SELinux and a user session"""
    subprocess.run("tar cz sysnet/*.py sysnet/*.json sysnet/*.xz tests/test_box.py | ssh -q -i %s -p %s -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null anna@127.0.0.1 'mkdir -p ~/src && tar xz -C ~/src'" % (vm.KEY, vm.PORT), shell=True, check=True)
    m.ssh(BLOCK + "install box", timeout=900)
    m.ssh("sudo dnf -y install python3-pytest python3-psutil gcc", timeout=900)
    said = m.ssh("cd ~/src && export SYSNET_BOX=1 && python3 -c 'from sysnet import box; print(\"limits\", box.fence()[:3])' && python3 -m pytest -q tests/test_box.py -k 'not window' 2>&1 | tail -40; true", timeout=900)
    say("the box:", said, kind="notice" if " failed" not in said and " passed" in said else "error")
    assert " passed" in said and " failed" not in said and " error" not in said and "systemd-run" in said
    assert not m.ssh("sudo ausearch -m avc -ts recent 2>/dev/null | grep -E 'bwrap|strace' | head -5; true"), "SELinux has something against it"


def main():
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", vm.KEY], check=True)
    disk = vm.fedora()
    subprocess.run(["qemu-img", "resize", "-q", disk, "20G"], check=True)
    (vm.HERE / "user").write_text("#cloud-config\nusers:\n  - name: anna\n    groups: wheel\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    shell: /bin/bash\n    ssh_authorized_keys: [" + json.dumps(vm.KEY.with_suffix(".pub").read_text().strip()) + "]\n")
    subprocess.run(["cloud-localds", vm.HERE / "seed.iso", vm.HERE / "user"], check=True)
    m = vm.Machine(disk, "-drive", f"if=virtio,format=raw,file={vm.HERE}/seed.iso", variables=vm.variables("vars.fd"))
    m.wait_ssh()
    copy(m)
    say("before:", state(m))
    try_the_box(m)
    m.ssh(BLOCK + "snap on")
    day = news(m)["rows"][0]
    say(news(m), m.ssh("sudo ls -la /boot/loader/entries; sudo cat /boot/loader/entries/*.conf; cat /proc/cmdline; systemctl list-timers sysnet-snapshot.timer --no-pager | head -2; true"))
    assert day["kernel"] == m.ssh("uname -r")
    default = m.ssh("sudo grubby --default-kernel")
    assert day["kernel"] in default

    # a new kernel, a new program, a broken setting, a letter of today; the old kernel goes, as it does after a few updates
    m.ssh("echo 'written today' > ~/letter; echo broken | sudo tee /etc/broken; sudo rm -f /etc/hostname; sudo dnf -y install tree", timeout=900)
    m.ssh("sudo dnf -y upgrade 'kernel*'", timeout=1200)
    m.ssh("sudo grub2-editenv - unset menu_auto_hide || true", check=False)
    restart(m)
    new = m.ssh("uname -r")
    if new != day["kernel"]:
        m.ssh(f"sudo dnf -y remove kernel-core-{day['kernel']} || true; ls /boot", timeout=600, check=False)
        assert not m.ssh(f"ls /boot/vmlinuz-{day['kernel']}", check=False), "the old kernel should be gone"
    say("after the update:", state(m))
    began = time.time()
    m.ssh(BLOCK + "snap back " + day["id"])
    took = time.time() - began
    assert news(m)["pending"] == day["id"]
    restart(m)
    say(f"back (took {took:.1f} s and a restart):", state(m))
    assert m.ssh("uname -r") == day["kernel"], "an older system with a newer kernel"
    assert not m.ssh("ls /etc/broken; command -v tree", check=False) and m.ssh("cat ~/letter") == "written today" and m.ssh("findmnt -rno SOURCE /").endswith("[/root]")
    say(m.ssh("rpm -q kernel-core; ls /etc/broken; command -v tree; cat /var/lib/sysnet/snapshots.json; true"))
    assert m.ssh("rpm -q kernel-core") == f"kernel-core-{day['kernel']}"
    assert not m.ssh("systemctl --failed --no-legend --plain", check=False), "services failed"
    assert news(m)["rows"][0]["why"] == "back" and news(m)["boot"] != m.ssh("cat /proc/sys/kernel/random/boot_id")

    # the system does not start any more: by way of the start menu
    m.ssh("sudo touch /etc/second-disaster")
    entry = m.ssh("sudo sh -c 'ls /boot/loader/entries | grep -- -0-sysnet- | tail -1'").removesuffix(".conf")
    m.ssh(f"sudo grub2-reboot {entry}")
    restart(m)
    say("from the start menu:", entry, state(m))
    assert "sysnet-snapshots/start-" in m.ssh("findmnt -rno SOURCE /") and not m.ssh("ls /etc/second-disaster", check=False) and m.ssh("cat ~/letter") == "written today"
    m.ssh("touch /tmp/x ~/y; sudo touch /etc/can-write")
    m.ssh(BLOCK + "snap run")
    m.ssh(BLOCK + "snap back " + entry.partition("-0-sysnet-")[2])
    restart(m)
    say("and for good:", state(m))
    assert m.ssh("findmnt -rno SOURCE /").endswith("[/root]") and not m.ssh("ls /etc/second-disaster", check=False)
    time.sleep(1)
    m.ssh(BLOCK + "snap now")
    m.ssh(BLOCK + "reset")
    left = m.ssh("sudo btrfs subvolume list /; sudo ls /boot/loader/entries /etc/systemd/system | grep -i sysnet; true")
    say("after the reset:", left)
    assert "sysnet" not in left.replace("sysnet-image", "")
    m.off()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        import traceback
        say(traceback.format_exc()[-3500:], kind="error")
        raise
    finally:
        subprocess.run(["sudo", "pkill", "-f", str(vm.HERE)])
        subprocess.run(["sudo", "rm", "-rf", vm.HERE])
