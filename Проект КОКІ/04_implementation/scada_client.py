import csv
import socket
import struct
import time
from datetime import datetime

SCADA_IP = "127.0.0.11"
PLC_IP = "127.0.0.10"
PLC_PORT = 5020
LEGIT_CSV = "../05_evidence/legit_writes.csv"
LEGIT_SOURCES = [
	("127.0.0.11", "SCADA A-08"),
	("127.0.0.13", "HMI A-07"),
	("127.0.0.14", "EngWS A-09")
]

def send_legit_write(src_ip, role_name, reg_addr, reg_val, tid, writer, f_csv):
	s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
	s.settimeout(2.0)
	s.bind((src_ip, 0))
	s.connect((PLC_IP, PLC_PORT))
	pkt = struct.pack(">HHHBBHH", tid, 0, 6, 1, 6, reg_addr, reg_val)
	ts_ms = time.time() * 1000.0
	s.sendall(pkt)
	s.recv(1024)
	s.close()
	writer.writerow([tid, src_ip, role_name, reg_addr, reg_val, f"{ts_ms:.3f}"])

def main():
	f_csv = open(LEGIT_CSV, "w", newline="", encoding="utf-8")
	writer = csv.writer(f_csv)
	writer.writerow(["tid", "src_ip", "role", "reg_addr", "reg_val", "send_timestamp_ms"])	
	
	sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
	sock.settimeout(2.0)
	sock.bind((SCADA_IP, 0))
	sock.connect((PLC_IP, PLC_PORT))
	print(f"[SCADA A-08] Підключено до PLC ({PLC_IP}:{PLC_PORT}) з {SCADA_IP}", flush=True)
	
	trans_id = 1
	legit_tid = 500
	try:
		while True:
			# Запит FC=03: прочитати 3 регістри починаючи з 0
			req = struct.pack(">HHHBBHH", trans_id, 0, 6, 1, 3, 0, 3)
			sock.sendall(req)
			resp = sock.recv(1024)
			if len(resp) >= 15:
				pump, level, pressure = struct.unpack(">HHH", resp[9:15])
				ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
				state_str = "ПРАЦЮЄ (1)" if pump == 1 else "ЗУПИНЕНО (0) [ТРИВОГА!]"
				print(f"[{ts}] [SCADA A-08] Насос: {state_str} | Рівень: {level}% | Тиск: {pressure/100:.2f} бар", flush=True)
				
				if pump == 0:
					legit_tid += 1
					send_legit_write("127.0.0.11", "SCADA A-08 (Recovery)", 0, 1, legit_tid, writer, f_csv)
					print(f"[{ts}] [SCADA A-08] Відновлення насоса A-02 -> FC=06 (reg=0, val=1)", flush=True)
			
			# Періодичний штатний запис від SCADA / HMI / EngWS (reg=3, val=75)
			src_ip, role_name = LEGIT_SOURCES[trans_id % len(LEGIT_SOURCES)]
			legit_tid += 1
			send_legit_write(src_ip, role_name, 3, 75, legit_tid, writer, f_csv)
				
			trans_id += 1
			time.sleep(1)
	except KeyboardInterrupt:
		print("\n[SCADA A-08] Зупинка опитування")
	finally:
		sock.close()
		f_csv.close()

if __name__ == "__main__":
	main()
