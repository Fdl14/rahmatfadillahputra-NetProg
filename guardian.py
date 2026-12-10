import csv
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import yaml
from netmiko import ConnectHandler

INVENTORY_FILE = "inventory.yaml"
STATE_FILE = "desired_state.yaml"
PLAYBOOK = "deploy_golden.yaml"


def muat_yaml(path):
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def uraikan_inventaris(data_inv):
    daftar_perangkat = []
    bawaan = data_inv.get("all", {}).get("vars", {})
    grup_anak = data_inv.get("all", {}).get("children", {})
    for nama_grup, cfg_grup in grup_anak.items():
        peran = "router" if "router" in nama_grup else "switch"
        var_grup = {**bawaan, **cfg_grup.get("vars", {})}
        for nama_dev, cfg_dev in (cfg_grup.get("hosts") or {}).items():
            cfg = {**var_grup, **(cfg_dev or {})}
            daftar_perangkat.append({
                "name": nama_dev,
                "role": peran,
                "ip": cfg.get("ansible_host"),
                "netmiko": {
                    "device_type": "cisco_ios",
                    "host": cfg.get("ansible_host"),
                    "username": cfg.get("ansible_user"),
                    "password": cfg.get("ansible_ssh_pass"),
                    "secret": cfg.get("ansible_become_pass", cfg.get("ansible_ssh_pass")),
                },
            })
    return daftar_perangkat


def cek_hostname(prompt, nama_dev, xyz):
    diharapkan = f"{nama_dev}-{xyz}"
    prompt_bersih = prompt.strip().rstrip("#>").strip()
    status = "COMPLIANT" if prompt_bersih == diharapkan else "DRIFT"
    aktual = prompt_bersih if status == "COMPLIANT" else f"diubah menjadi {prompt_bersih}"
    return "GS-01", "hostname", diharapkan, aktual, status


def cek_syslog(running_cfg, ip_syslog):
    diharapkan = f"logging host {ip_syslog}"
    ditemukan = any(baris.strip() == diharapkan for baris in running_cfg.splitlines())
    status = "COMPLIANT" if ditemukan else "DRIFT"
    aktual = diharapkan if ditemukan else "tidak ada (missing)"
    return "GS-02", "syslog", diharapkan, aktual, status


def cek_loopback(conn, cfg_lp):
    nama_lp = cfg_lp["name"]
    ip_harap = cfg_lp["ip"]
    desc_harap = cfg_lp["description"]
    diharapkan = f"aktif (up) + {ip_harap} + {desc_harap}"

    out_intf = conn.send_command(f"show interfaces {nama_lp}")
    out_cfg = conn.send_command(f"show running-config interface {nama_lp}")

    admin_down = "administratively down" in out_intf.lower()
    status_up = ("line protocol is up" in out_intf.lower() or "is up" in out_intf.lower()) and not admin_down
    ada_ip = bool(re.search(rf"\bip address\s+{re.escape(ip_harap)}\b", out_cfg))
    cocok_desc = re.search(r"^\s*description\s+(.+)$", out_cfg, re.MULTILINE)
    desc_aktual = cocok_desc.group(1).strip() if cocok_desc else "tidak ada (missing)"

    if admin_down:
        return "GS-03", nama_lp, diharapkan, "shutdown", "DRIFT"
    if not status_up:
        return "GS-03", nama_lp, diharapkan, "down", "DRIFT"
    if not ada_ip:
        return "GS-03", nama_lp, diharapkan, "IP tidak ditemukan", "DRIFT"
    if desc_aktual != desc_harap:
        return "GS-03", nama_lp, diharapkan, f"deskripsi={desc_aktual}", "DRIFT"
    return "GS-03", nama_lp, diharapkan, "OK", "COMPLIANT"


def cek_vlan(conn, cfg_vlan):
    vid = int(cfg_vlan["id"])
    nama_harap = cfg_vlan["name"]
    diharapkan = nama_harap
    out = conn.send_command(f"show vlan id {vid}")
    baris_cocok = [ln.strip() for ln in out.splitlines() if re.match(rf"^\s*{vid}\s+", ln)]
    if not baris_cocok:
        return "GS-04", f"VLAN {vid}", diharapkan, "tidak ada (missing)", "DRIFT"
    bagian = baris_cocok[0].split()
    nama_aktual = bagian[1] if len(bagian) >= 2 else "tidak ada (missing)"
    status = "COMPLIANT" if nama_aktual == nama_harap else "DRIFT"
    aktual = nama_aktual if status == "COMPLIANT" else f"diubah menjadi {nama_aktual}"
    return "GS-04", f"VLAN {vid}", diharapkan, aktual, status


def pantau_perangkat(dev, kebijakan):
    xyz = str(kebijakan["npm_xyz"])
    ip_syslog = str(kebijakan["syslog_server"])
    hasil = []
    try:
        with ConnectHandler(**dev["netmiko"]) as conn:
            conn.enable()
            prompt = conn.find_prompt()
            run_cfg = conn.send_command("show running-config")
            hasil.append((dev["name"], *cek_hostname(prompt, dev["name"], xyz)))
            hasil.append((dev["name"], *cek_syslog(run_cfg, ip_syslog)))
            if dev["role"] == "router":
                hasil.append((dev["name"], *cek_loopback(conn, kebijakan["router_policy"]["loopback"])))
            else:
                hasil.append((dev["name"], *cek_vlan(conn, kebijakan["switch_policy"]["critical_vlan"])))
        return dev["name"], True, hasil
    except Exception as exc:
        pesan_err = str(exc).splitlines()[0] if str(exc) else "tidak dapat dihubungi"
        hasil.append((dev["name"], "SYS-00", "konektivitas", pesan_err, "UNREACHABLE"))
        return dev["name"], False, hasil


def pantau_semua(daftar_perangkat, kebijakan):
    jumlah_worker = min(7, max(1, len(daftar_perangkat)))
    semua_hasil = []
    peta_terjangkau = {}
    with ThreadPoolExecutor(max_workers=jumlah_worker) as pool:
        for nama_dev, terjangkau, res_dev in pool.map(lambda d: pantau_perangkat(d, kebijakan), daftar_perangkat):
            peta_terjangkau[nama_dev] = terjangkau
            semua_hasil.extend(res_dev)
    return semua_hasil, peta_terjangkau


def jalankan_ansible(daftar_host, playbook=PLAYBOOK, timeout=300):
    batas_host = ",".join(sorted(set(daftar_host)))
    perintah = [
        "ansible-playbook",
        "-i",
        INVENTORY_FILE,
        playbook,
        "--limit",
        batas_host,
    ]
    proses = subprocess.run(perintah, capture_output=True, text=True, timeout=timeout)
    gabungan = proses.stdout + ("\n" + proses.stderr if proses.stderr else "")
    ringkasan = gabungan.split("PLAY RECAP")[-1].strip() if "PLAY RECAP" in gabungan else gabungan.strip()
    return proses.returncode, ringkasan, " ".join(perintah)


def siapkan_csv(path_csv):
    if not os.path.exists(path_csv):
        with open(path_csv, "w", newline="", encoding="utf-8") as f:
            penulis = csv.writer(f)
            penulis.writerow(["timestamp", "cycle", "device", "code", "item", "expected", "actual", "status", "action"])


def tambah_csv(path_csv, baris_data):
    with open(path_csv, "a", newline="", encoding="utf-8") as f:
        penulis = csv.writer(f)
        penulis.writerows(baris_data)


def tambah_laporan(path_laporan, teks):
    with open(path_laporan, "a", encoding="utf-8") as f:
        f.write(teks + "\n")


def main():
    kebijakan = muat_yaml(STATE_FILE)
    data_inv = muat_yaml(INVENTORY_FILE)
    daftar_perangkat = uraikan_inventaris(data_inv)

    xyz = str(kebijakan["npm_xyz"])
    interval_poll = int(kebijakan.get("guardian", {}).get("poll_interval", 15))
    maks_percobaan = int(kebijakan.get("guardian", {}).get("max_heal_attempts", 3))

    path_csv = f"monitoring_log_{xyz}.csv"
    path_laporan = f"incident_report_{xyz}.md"
    siapkan_csv(path_csv)

    nama_semua = ", ".join(d["name"] for d in daftar_perangkat)
    print(f"[GUARDIAN-{xyz}] memantau {nama_semua} setiap {interval_poll} detik")

    siklus = 0
    insiden = None
    nomor_insiden = 0
    kunci_drift_sebelumnya = set()

    while True:
        siklus += 1
        waktu = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        waktu_mulai = time.monotonic()
        hasil, peta_terjangkau = pantau_semua(daftar_perangkat, kebijakan)
        durasi_poll = time.monotonic() - waktu_mulai

        print(f"[{waktu}] siklus {siklus}")
        for nama_dev, kode, item, diharapkan, aktual, status in hasil:
            if status == "COMPLIANT":
                print(f"  [OK] {nama_dev} {kode} {item}")
            elif status == "DRIFT":
                print(f"  [DRIFT] {nama_dev} {kode} {item}: diharapkan {diharapkan}, aktual {aktual}")
            else:
                print(f"  [UNREACHABLE] {nama_dev} {kode} {item}: {aktual}")
        print(f"  memantau {len(daftar_perangkat)} perangkat dalam {durasi_poll:.1f} detik")

        baris_drift = [r for r in hasil if r[5] == "DRIFT"]
        host_drift = sorted({r[0] for r in baris_drift if peta_terjangkau.get(r[0], False)})
        kunci_drift_kini = {(r[0], r[1], r[2]) for r in baris_drift}
        ada_unreachable = any(not v for v in peta_terjangkau.values())

        aksi_baris = {}
        if baris_drift:
            if insiden is None:
                nomor_insiden += 1
                insiden = {
                    "id": nomor_insiden,
                    "waktu_mulai_str": waktu,
                    "waktu_mulai_mono": waktu_mulai,
                    "percobaan": 0,
                    "eskalasi_dicatat": False,
                }
                baris_tabel = [
                    f"## Insiden #{insiden['id']} terdeteksi pada {waktu}",
                    "| Perangkat | Kode | Item | Diharapkan | Aktual |",
                    "|---|---|---|---|---|",
                ]
                for nama_dev, kode, item, diharapkan, aktual, _ in baris_drift:
                    baris_tabel.append(f"| {nama_dev} | {kode} | {item} | {diharapkan} | {aktual} |")
                tambah_laporan(path_laporan, "\n".join(baris_tabel))

            if insiden["percobaan"] < maks_percobaan:
                insiden["percobaan"] += 1
                ke = insiden["percobaan"]
                if host_drift:
                    print(f"  [AUTO-HEAL] percobaan {ke}/{maks_percobaan}: {PLAYBOOK} --limit {','.join(host_drift)}")
                    rc, ringkasan, cmd_lengkap = jalankan_ansible(host_drift, playbook=PLAYBOOK)
                    tambah_laporan(
                        path_laporan,
                        f"### Percobaan remediasi {ke}\nPerintah: `{cmd_lengkap}` (exit {rc})\n```text\n{ringkasan}\n```",
                    )
                for idx, r in enumerate(hasil):
                    aksi_baris[idx] = "TRIGGER_ANSIBLE" if r[5] == "DRIFT" else "NONE"
            else:
                print("  [ESCALATE] batas penyembuhan otomatis tercapai, menunggu penanganan manual")
                if not insiden["eskalasi_dicatat"]:
                    insiden["eskalasi_dicatat"] = True
                    tambah_laporan(
                        path_laporan,
                        f"### Eskalasi ({waktu})\nMasih mengalami drift setelah {maks_percobaan} percobaan remediasi.",
                    )
                for idx in range(len(hasil)):
                    aksi_baris[idx] = "ESCALATE_HUMAN"

            kunci_drift_sebelumnya = kunci_drift_kini
        else:
            if insiden is not None and not ada_unreachable:
                ttr = int(round(time.monotonic() - insiden["waktu_mulai_mono"]))
                print(f"  [RECOVERED] insiden #{insiden['id']} ditutup, waktu pemulihan (time to recover) {ttr} detik")
                tambah_laporan(
                    path_laporan,
                    f"### Terverifikasi pulih ({waktu})\nTime to recover: {ttr} detik setelah {insiden['percobaan']} percobaan.\n",
                )
                for idx, r in enumerate(hasil):
                    kunci = (r[0], r[1], r[2])
                    aksi_baris[idx] = "VERIFIED_RECOVERED" if kunci in kunci_drift_sebelumnya else "NONE"
                insiden = None
                kunci_drift_sebelumnya = set()
            else:
                for idx in range(len(hasil)):
                    aksi_baris[idx] = "NONE"

        batch_csv = []
        for idx, (nama_dev, kode, item, diharapkan, aktual, status) in enumerate(hasil):
            batch_csv.append([waktu, siklus, nama_dev, kode, item, diharapkan, aktual, status, aksi_baris.get(idx, "NONE")])
        tambah_csv(path_csv, batch_csv)

        time.sleep(interval_poll)


if __name__ == "__main__":
    main()
