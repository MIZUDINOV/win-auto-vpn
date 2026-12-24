"""Builds what the lab server needs: packages, throw-away keys and the overlay
that Alpine Linux loads at boot. Also writes the client profiles.

Usage: make-server.py LAB_DIR   (LAB_DIR/download must hold APKINDEX)
"""
import base64, io, pathlib, subprocess, sys, tarfile, urllib.request

lab = pathlib.Path(sys.argv[1])
here = pathlib.Path(__file__).parent / "server"
REPO = "https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/"
WANTED = ["wireguard-tools-wg", "python3"]


def key_pair():
    pem = subprocess.run(["openssl", "genpkey", "-algorithm", "X25519"], check=True, capture_output=True).stdout
    def der(*extra):
        return subprocess.run(["openssl", "pkey", "-outform", "DER", *extra], input=pem, check=True, capture_output=True).stdout
    return tuple(base64.b64encode(d[-32:]).decode() for d in (der(), der("-pubout")))


# Packages with everything they depend on.
packages, provides = {}, {}
for block in (lab / "download/APKINDEX").read_text(encoding="utf8").split("\n\n"):
    p = {l[0]: l[2:] for l in block.splitlines() if l[1:2] == ":"}
    if "P" in p:
        packages[p["P"]] = p
        for name in [p["P"], *p.get("p", "").split()]:
            provides.setdefault(name.split("=")[0], p["P"])
need, queue = {}, list(WANTED)
while queue:
    dep = queue.pop()
    if dep.startswith("!"):
        continue
    for sign in "<>=~":
        dep = dep.split(sign)[0]
    name = provides[dep]
    if name not in need:
        need[name] = packages[name]
        queue += packages[name].get("D", "").split()
apks = lab / "download/apks"
apks.mkdir(exist_ok=True)
for p in need.values():
    file = apks / f"{p['P']}-{p['V']}.apk"
    if not file.exists() or file.stat().st_size != int(p["S"]):
        urllib.request.urlretrieve(REPO + file.name, file)
    assert file.stat().st_size == int(p["S"]), file
print(len(need), "packages:", " ".join(sorted(need)))

server, client = key_pair(), key_pair()
files = {
    "opt/lab/server.conf": f"[Interface]\nPrivateKey = {server[0]}\nListenPort = 51820\n",
    "opt/lab/peer.conf": f"[Peer]\nPublicKey = {client[1]}\nAllowedIPs = 10.8.0.2/32, fd08::2/128\n",
    "opt/lab/peer.key": client[1] + "\n",
    "etc/hostname": "lab-server\n",
    "etc/network/interfaces": "auto lo\niface lo inet loopback\n",
    "etc/apk/world": "alpine-base\n",
    # Asks Alpine to start its usual boot services although an overlay exists.
    "etc/.default_boot_services": "",
}
out = lab / "linux/iso"
out.mkdir(parents=True, exist_ok=True)
with tarfile.open(out / "lab.apkovl.tar.gz", "w:gz") as tar:
    def add(name, data, mode=0o644):
        info = tarfile.TarInfo(name)
        info.size, info.mode = len(data), mode
        tar.addfile(info, io.BytesIO(data))
    for name, text in files.items():
        add(name, text.encode(), 0o600 if name.endswith(".conf") else 0o644)
    add("opt/lab/server.py", (here / "server.py").read_bytes())
    add("etc/local.d/lab.start", (here / "lab.start").read_bytes(), 0o755)
    for f in apks.iterdir():
        if any(f.name == f"{p['P']}-{p['V']}.apk" for p in need.values()):
            add("opt/lab/apks/" + f.name, f.read_bytes())
    link = tarfile.TarInfo("etc/runlevels/default/local")
    link.type, link.linkname = tarfile.SYMTYPE, "/etc/init.d/local"
    tar.addfile(link)

windows = lab / "windows"
windows.mkdir(exist_ok=True)
for name, v6 in (("lab-v4.conf", False), ("lab-v6.conf", True)):
    (windows / name).write_text(
        f"[Interface]\nPrivateKey = {client[0]}\n"
        f"Address = 10.8.0.2/32{', fd08::2/128' if v6 else ''}\nDNS = 10.8.0.1\n\n"
        f"[Peer]\nPublicKey = {server[1]}\nEndpoint = vpn.lab.test:51820\n"
        f"AllowedIPs = 0.0.0.0/0{', ::/0' if v6 else ''}\nPersistentKeepalive = 25\n", encoding="utf8")
print("done")
