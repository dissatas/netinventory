# NetInventory — ตรวจสอบ Spec คอมพิวเตอร์และ Software ในเครือข่ายบริษัท

ระบบเก็บข้อมูลฮาร์ดแวร์และโปรแกรมที่ติดตั้งของทุกเครื่องในเครือข่าย แสดงผลเป็นหน้าเว็บ เรียงตาม IP

- **Web dashboard**: รายการเครื่องตาม IP, spec (CPU / RAM / ดิสก์ / การ์ดจอ / จอ / เครื่องพิมพ์), สภาพเครื่อง (ดิสก์ใกล้เต็ม, ดิสก์เสื่อม, RAM น้อย, ไม่มี SSD, OS หมดอายุ, ไม่มี Antivirus), รายการ software, ประวัติการเปลี่ยนแปลง (ติดตั้ง/ถอน/อัปเดตโปรแกรม, เปลี่ยนฮาร์ดแวร์), ค้นหาโปรแกรมข้ามทุกเครื่อง, Export CSV เปิดใน Excel ได้
- **สแกน IP**: ใส่ช่วง IP (เช่น `192.168.1.0/24`) เพื่อหาทุกอุปกรณ์ที่ออนไลน์ และดูว่าเครื่องไหนยังไม่ได้ติดตั้ง Agent
- **Agent**: ตัวเก็บข้อมูลบนเครื่องลูก Windows (ไฟล์ติดตั้ง `.exe`) และ Linux ส่งข้อมูลทุก 4 ชั่วโมงและทุกครั้งที่เปิดเครื่อง

```
 เครื่องลูก (Agent)  ──HTTP POST ทุก 4 ชม.──▶  NetInventory Server  ◀── เปิดหน้าเว็บ (IT)
 Windows / Linux                             (Web + SQLite)  ──ping/port scan──▶ ช่วง IP
```

> ทำไมต้องมี Agent? การอ่าน spec และรายการโปรแกรมจากเครื่องอื่นผ่าน IP อย่างเดียว (agentless) ต้องใช้รหัส admin ของทุกเครื่อง เปิด WMI/RPC ผ่าน firewall และมักติดปัญหาบนเครื่องที่ไม่ได้อยู่ในโดเมน การติด Agent ตัวเล็ก ๆ (เป็นสคริปต์ PowerShell ที่รันด้วย Task Scheduler ไม่มี service ค้างในเครื่อง) จึงเสถียรกว่า ส่วนการสแกน IP ใช้หาเครื่องที่ยังไม่ได้ติด Agent

---

## 1. ติดตั้ง Server (เลือกวิธีใดวิธีหนึ่ง)

### ก. Windows — ไฟล์ exe ตัวเดียว (ง่ายที่สุด)
1. ดาวน์โหลด `NetInventory-Server.exe` จากหน้า [Releases](../../releases/latest)
2. วางไว้ในโฟลเดอร์ เช่น `C:\NetInventory\` แล้วดับเบิลคลิก
3. หน้าต่างจะแสดง **รหัสเข้าเว็บ (admin / รหัสผ่าน)** และ **Agent Token** — ค่าถูกเก็บไว้ที่ `C:\NetInventory\data\config.json`
4. เปิด firewall พอร์ต 8080 (รันใน PowerShell แบบ admin):
   ```powershell
   New-NetFirewallRule -DisplayName "NetInventory" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow
   ```
5. เปิดเว็บ `http://<IP เครื่อง server>:8080/`

ให้รันอัตโนมัติตอนเปิดเครื่อง: สร้าง Task Scheduler ให้รัน `NetInventory-Server.exe` เมื่อ "At startup" ด้วยบัญชี SYSTEM

### ข. Docker (Linux / NAS)
```bash
git clone https://github.com/<owner>/netinventory.git && cd netinventory
docker compose up -d --build
docker logs netinventory      # ดูรหัสผ่านและ token
```

### ค. Python
```bash
cd server && pip install -r requirements.txt && python app.py
```

ตั้งค่าผ่าน environment variable ได้: `NETINV_PORT` (8080), `NETINV_ADMIN_USER`, `NETINV_ADMIN_PASSWORD`, `NETINV_AGENT_TOKEN`, `NETINV_DATA_DIR`

---

## 2. ติดตั้ง Agent บนเครื่องลูก

ดู **Server URL** และ **Agent Token** ได้ในเว็บ แท็บ “ติดตั้ง Agent”

### Windows ทีละเครื่อง
ดาวน์โหลด `NetInventoryAgent-Setup.exe` จาก [Releases](../../releases/latest) → ดับเบิลคลิก → กรอก Server URL และ Token → เสร็จ

### Windows ทั้งบริษัท (เงียบ ไม่ถามอะไร)
วางไฟล์ไว้บน share แล้วสั่งผ่าน GPO Startup Script, PDQ Deploy หรือ RMM:
```bat
\\SERVER\share\NetInventoryAgent-Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /SERVER="http://192.168.1.10:8080" /TOKEN="xxxx"
```
หรือไม่ใช้ไฟล์ติดตั้ง ใช้สคริปต์จาก `NetInventoryAgent-Windows-scripts.zip`:
```powershell
powershell -ExecutionPolicy Bypass -File install.ps1 -Server http://192.168.1.10:8080 -Token xxxx
```

### Linux
```bash
tar xzf netinventory-agent-linux.tar.gz && cd linux
sudo ./install.sh http://192.168.1.10:8080 xxxx
```
(แนะนำติดตั้ง `dmidecode` และ `smartmontools` เพื่อให้ได้ข้อมูล RAM รายแถวและสุขภาพดิสก์)

### ทดสอบโดยไม่ส่งข้อมูล
```powershell
powershell -ExecutionPolicy Bypass -File NetInventoryAgent.ps1 -OutFile report.json
```

### ถอนการติดตั้ง
Windows: Control Panel → Programs → NetInventory Agent → Uninstall · Linux: `sudo ./uninstall.sh`

---

## 3. ดึงข้อมูลจากหน้าเว็บโดยไม่ลง Agent (WMI)

แท็บ “สแกน IP” → การ์ด “ดึง spec และ software ผ่าน WMI” ใส่ช่วง IP (`192.168.1.0/24`, `192.168.1.10-50` หรือหลาย IP คั่นด้วย comma) พร้อมชื่อผู้ใช้/รหัสผ่านที่เป็น admin ของเครื่องปลายทาง แล้วกด “ดึงข้อมูล” — ได้ข้อมูลชุดเดียวกับ Agent (เครื่องที่ได้มาจาก WMI จะมีป้าย `WMI` ในตาราง)

เงื่อนไข:
- Server ต้องรันบน **Windows** (`NetInventory-Server.exe`) เพราะใช้ WMI ของ Windows
- บัญชีที่ใช้ต้องเป็น **admin ของเครื่องปลายทาง** — ในโดเมนใช้ Domain Admin หรือกลุ่มที่เป็น local admin ผ่าน GPO
- เครื่องปลายทางต้องเปิด firewall ให้ WMI (ผ่าน GPO: *Windows Defender Firewall → Inbound Rules → Windows Management Instrumentation (WMI)* หรือคำสั่ง
  `netsh advfirewall firewall set rule group="Windows Management Instrumentation (WMI)" new enable=yes`) หรือเปิด WinRM (`Enable-PSRemoting`)
- เครื่องที่ **ไม่อยู่ในโดเมน** (workgroup) และใช้บัญชี local admin: ต้องตั้ง `LocalAccountTokenFilterPolicy=1` ที่เครื่องปลายทาง
- รหัสผ่านไม่ถูกบันทึกลงดิสก์ ใช้เฉพาะรอบที่สแกน และข้อมูลเป็นภาพ ณ เวลาที่สแกน — ถ้าต้องการให้อัปเดตอัตโนมัติ ให้ลง Agent

## ข้อมูลที่เก็บ

| หมวด | Windows | Linux |
|---|---|---|
| เครื่อง | ผู้ผลิต, รุ่น, Serial/Service tag, เมนบอร์ด, BIOS | เหมือนกัน (ผ่าน DMI) |
| OS | ชื่อ, เวอร์ชัน (เช่น 23H2), build, วันที่ติดตั้ง, บูตล่าสุด, Windows Update ล่าสุด | distro, kernel, บูตล่าสุด |
| CPU / RAM | รุ่น, cores/threads, RAM รวม + รายแถว (ขนาด/ความเร็ว/part no.) | เหมือนกัน (รายแถวต้องมี dmidecode) |
| ดิสก์ | รุ่น, ขนาด, SSD/HDD, NVMe/SATA, สุขภาพดิสก์, พื้นที่ว่างแต่ละไดรฟ์ | เหมือนกัน (สุขภาพต้องมี smartctl) |
| อื่น ๆ | การ์ดจอ, การ์ดแลน/IP/MAC, จอภาพ (รุ่น/serial), เครื่องพิมพ์, Antivirus, ผู้ใช้ที่ล็อกอิน | การ์ดจอ, การ์ดแลน |
| Software | ทุกโปรแกรมใน Programs and Features (ทั้ง 32/64-bit และที่ติดตั้งราย user) | แพ็กเกจ dpkg / rpm / pacman |

## ความปลอดภัย / สิทธิ์ที่ต้องใช้
- ติดตั้ง Agent ต้องใช้สิทธิ์ **Administrator** หนึ่งครั้ง หลังจากนั้น Agent รันเป็น SYSTEM ผ่าน Task Scheduler
- Agent ส่งข้อมูลออกไปหา server อย่างเดียว ไม่เปิดพอร์ตรับบนเครื่องลูก
- Token ของ Agent เก็บที่ `C:\ProgramData\NetInventory\config.json` อ่านได้เฉพาะ SYSTEM และ Administrators
- หน้าเว็บมีรหัสผ่าน (HTTP Basic) — ค่าเริ่มต้นใช้ HTTP ภายใน LAN หากต้องการเข้าจากนอกบริษัทควรวางหลัง reverse proxy ที่มี HTTPS หรือ VPN
- การสแกน IP ใช้แค่ ping และเช็คพอร์ตทั่วไป (22, 80, 135, 139, 443, 445, 3389, 5985, 9100) ไม่ล็อกอินเข้าเครื่องใด ๆ — ควรแจ้งทีม network/security ก่อนสแกน

## สร้าง Release ใหม่
แก้โค้ดแล้ว push tag:
```bash
git tag v1.0.1 && git push origin v1.0.1
```
GitHub Actions จะสร้าง `NetInventoryAgent-Setup.exe`, `NetInventory-Server.exe`, ไฟล์ Linux และ Docker image (`ghcr.io/<owner>/netinventory`) แล้วแนบในหน้า Releases ให้อัตโนมัติ

> ถ้า repo เป็น **private** คนที่ดาวน์โหลดไฟล์จาก Releases ต้องมีสิทธิ์เข้า repo — สำหรับการติดตั้งทั้งบริษัท ให้ดาวน์โหลดมาวางบน file share ภายในแทน

## โครงสร้างโปรเจกต์
```
server/            FastAPI + SQLite + หน้าเว็บ (static/)
agent/windows/     NetInventoryAgent.ps1, install.ps1, uninstall.ps1, installer.iss (Inno Setup)
agent/linux/       netinventory-agent.py, install.sh, uninstall.sh
.github/workflows/ ci.yml (ทดสอบ agent บน Windows จริง), release.yml (สร้างไฟล์ติดตั้ง)
```
