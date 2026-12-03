import sys
import socket
import struct
import threading
import time
from datetime import datetime

PLC_IP = "127.0.0.10"
PLC_PORT = 5020
LOG_FILE = "../05_evidence/plc.log"
ALLOW_WRITE_IPS = {"127.0.0.11", "127.0.0.13", "127.0.0.14"}
PROTECT_MODE = "--protect" in sys.argv

# Регістри PLC: [0] = Стан насоса (1=ON, 0=OFF), [1] = Рівень води (%), [2] = Тиск (бар * 100), [3]=Уставка рівня (%)
registers = [1, 75, 420, 75]
lock = threading.Lock()

def log_event(message):
	ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
	line = f"[{ts}] [PLC A-06] {message}"
	print(line)
	with open(LOG_FILE, "a", encoding="utf-8") as f:
		f.write(line + "\n")

def process_simulator():
	while True:
		time.sleep(2)
		with lock:
			if registers[0] == 1:
				registers[2] = 420
			else:
				if registers[2] > 100:
					registers[2] -= 50

def handle_client(conn, addr):
	client_ip = addr[0]
	try:
		while True:
			data = conn.recv(1024)
			if not data or len(data) < 12:
				break
			
			trans_id, proto_id, length, unit_id, func_code = struct.unpack(">HHHBB", data[:8])
			
			if func_code == 3:
				start_addr, count = struct.unpack(">HH", data[8:12])
				with lock:
					vals = registers[start_addr:start_addr + count]
				byte_count = len(vals) * 2
				payload = struct.pack(">BB", func_code, byte_count) + b"".join(struct.pack(">H", v) for v in vals)
				mbap = struct.pack(">HHHB", trans_id, proto_id, len(payload) + 1, unit_id)
				conn.sendall(mbap + payload)
			
			elif func_code == 6:
				reg_addr, reg_val = struct.unpack(">HH", data[8:12])
				if PROTECT_MODE and client_ip not in ALLOW_WRITE_IPS:
					log_event(f"BLOCKED: FC=06 (reg={reg_addr}, val={reg_val}) від {client_ip} -> Exception 0x04")
					exc_resp = struct.pack(">HHHBBB", trans_id, proto_id, 3, unit_id, func_code | 0x80, 0x04)
					conn.sendall(exc_resp)
				else:
					with lock:
						old_val = registers[reg_addr]
						registers[reg_addr] = reg_val
					if reg_addr == 0 and reg_val == 0:
						log_event(f"CRITICAL: Отримано команду FC=06 (Write Register) від {client_ip} -> Зупинка насоса A-02 (було {old_val}, стало {reg_val})!")
					else:
						log_event(f"INFO: Запис у регістр {reg_addr} значення {reg_val} від {client_ip}")
					conn.sendall(data[:12])
	except Exception:
		pass
	finally:
		conn.close()

def main():
	open(LOG_FILE, "w").close()
	mode_str = "ЗАХИЩЕНИЙ (--protect: Allow-list увімкнено)" if PROTECT_MODE else "БАЗОВИЙ (без захисту)"
	log_event(f"Запуск модельного PLC на {PLC_IP}:{PLC_PORT} | Режим: {mode_str} | Початковий стан насоса A-02: ON (1)")
	threading.Thread(target=process_simulator, daemon=True).start()
	
	server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
	server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
	server.bind((PLC_IP, PLC_PORT))
	server.listen(5)
	
	while True:
		conn, addr = server.accept()
		threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
if __name__ == "__main__":
	main()
