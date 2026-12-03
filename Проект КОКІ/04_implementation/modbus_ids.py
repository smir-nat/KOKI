import socket
import struct
import time
from datetime import datetime

INTERFACE = "lo"
TARGET_PORT = 5020
ALLOWED_WRITTERS = {"127.0.0.11", "127.0.0.13", "127.0.0.14"}
IDS_LOG = "../05_evidence/ids_alerts.log"
IDS_CSV = "../05_evidence/ids_detections.csv"

def main():
	with open(IDS_LOG, "w", encoding="utf-8") as f:
		f.write("ЖУРНАЛ СИСТЕМИ ДЕТЕКТУВАННЯ АНОМАЛЬНИХ КОМАНД MODBUS TCP (IDS)\n")
	with open(IDS_CSV, "w", encoding="utf-8") as f:
		f.write("alert_id,tid,detect_timestamp_ms,iso_time,src_ip,dst_ip,func_code,reg_addr,reg_val\n")
	
	raw_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
	raw_sock.bind((INTERFACE, 0))
	
	print(f"[MODBUS-IDS] Запущено моніторинг на інтерфейсі '{INTERFACE}' (порт {TARGET_PORT}) ...")
	print(f"[MODBUS-IDS] Дозволені джерела запису (FC=06/16): {ALLOWED_WRITTERS}")
	
	alert_count = 0
	try:
		while True:
			raw_data, addr = raw_sock.recvfrom(65535)
			if len(addr) >= 3 and addr[2] == socket.PACKET_OUTGOING:
				continue
			detect_ms = time.time() * 1000.0
			
			eth_proto = struct.unpack("!H", raw_data[12:14])[0]
			if eth_proto != 0x0800:
				continue
			
			ip_header = raw_data[14:34]
			iph = struct.unpack("!BBHHHBBH4s4s", ip_header)
			ihl = (iph[0] & 0xF) * 4
			protocol = iph[6]
			src_ip = socket.inet_ntoa(iph[8])
			dst_ip = socket.inet_ntoa(iph[9])
			
			if protocol != 6:
				continue
			
			tcp_start = 14 + ihl
			tcp_header = raw_data[tcp_start:tcp_start + 20]
			tcph = struct.unpack("!HHLLBBHHH", tcp_header)
			src_port, dst_port = tcph[0], tcph[1]
			tcp_len = (tcph[4] >> 4) * 4
			
			if dst_port != TARGET_PORT:
				continue
			
			payload = raw_data[tcp_start + tcp_len:]
			if len(payload) < 12:
				continue
			
			trans_id, proto_id, _, _, func_code = struct.unpack(">HHHBB", payload[:8])
			if proto_id != 0:
				continue
			
			if func_code in (6, 16) and src_ip not in ALLOWED_WRITTERS:
				reg_addr, reg_val = struct.unpack(">HH", payload[8:12])
				alert_count += 1
				iso_now = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
				action_txt = "Несанкціонована зупинка насоса A-02" if (reg_addr == 0 and reg_val == 0) else f"Несанкціонований запис у регістр {reg_addr}"
				alert_msg = (
					f"[{iso_now}] [ALERT #{alert_count}] АНОМАЛЬНА КОМАНДА MODBUS TCP (Сценарій R-03, TID={trans_id})! "
					f"Джерело: {src_ip} -> Ціль: {dst_ip}:{dst_port} | FC={func_code:02d} (Write) | "
					f"Регістр={reg_addr}, Значення={reg_val} ({action_txt})"
				)
				print("\033[91m" + alert_msg + "\033[0m")
				with open(IDS_LOG, "a", encoding="utf-8") as f:
					f.write(alert_msg + "\n")
				with open(IDS_CSV, "a", encoding="utf-8") as f:
					f.write(f"{alert_count},{trans_id},{detect_ms:.3f},{iso_now},{src_ip},{dst_ip},{func_code},{reg_addr},{reg_val}\n")
	except KeyboardInterrupt:
		print(f"\n[MODBUS-IDS] Моніторинг зупинено. Всього зафіксовано тривог: {alert_count}")

if __name__ == "__main__":
	main()
