import csv
import matplotlib.pyplot as plt

with open("../05_evidence/attacker_before.csv", "r", encoding="utf-8") as f:
    attacks_before = list(csv.DictReader(f))

with open("../05_evidence/attacker_after.csv", "r", encoding="utf-8") as f:
    attacks = {int(r["tid"]): r for r in csv.DictReader(f)}

with open("../05_evidence/ids_detections.csv", "r", encoding="utf-8") as f:
    detections = {int(r["tid"]): r for r in csv.DictReader(f)}

with open("../05_evidence/legit_writes.csv", "r", encoding="utf-8") as f:
	legit_writes = list(csv.DictReader(f))

tids = sorted(attacks.keys())
detected_tids = [t for t in tids if t in detections]
blocked_tids = [t for t in tids if attacks[t]["plc_response"].startswith("BLOCKED")]

tpr = (len(detected_tids) / len(tids)) * 100.0 if tids else 0.0
block_rate = (len(blocked_tids) / len(tids)) * 100.0 if tids else 0.0

legit_tids = {int(r["tid"]) for r in legit_writes}
false_positives = [
	t for t in detections
	if t in legit_tids or detections[t]["src_ip"] in {"127.0.0.11", "127.0.0.13", "127.0.0.14"}
]
fpr = (len(false_positives) / len(legit_writes)) * 100.0 if legit_writes else 0.0

latencies = []
print("РЕЗУЛЬТАТИ ВЕРИФІКАЦІЇ ЗАХОДУ БЕЗПЕКИ (СЦЕНАРІЙ R-03)")
for idx, t in enumerate(detected_tids, start=1):
	send_ms = float(attacks[t]["send_timestamp_ms"])
	det_ms = float(detections[t]["detect_timestamp_ms"])
	lat = det_ms - send_ms
	latencies.append(lat)
	print(f"Тест №{idx} (TID={t}): затримка виявлення = {lat:.3f} мс | Статус PLC: {attacks[t]['plc_response']}")
	
exec_before = sum(1 for r in attacks_before if r["plc_response"] == "EXECUTED_OK")
exec_after = sum(1 for r in attacks.values() if r["plc_response"] == "EXECUTED_OK")
avg_lat = sum(latencies) / len(latencies) if latencies else 0.0
min_lat = min(latencies) if latencies else 0.0
max_lat = max(latencies) if latencies else 0.0

print("----------------")
print(f"Успішних атак (ДО -> ПІСЛЯ): {exec_before}/{len(attacks_before)} -> {exec_after}/{len(tids)}")
print(f"Повнота виявлення (TPR): {len(detected_tids)}/{len(tids)} ({tpr:.1f}%)")
print(f"Ефективність блокування: {len(blocked_tids)}/{len(tids)} ({block_rate:.1f}%)")
print(f"Хибні спрацювання (FPR): {len(false_positives)}/{len(legit_writes)} штатних записів ({fpr:.1f}% - за конструкцією білого списку)")
print(f"Середній час виявлення: {avg_lat:.3f} мс | Мін: {min_lat:.3f} мс | Макс: {max_lat:.3f} мс")

if latencies:
    plt.figure(figsize=(8, 4.8))
    labels = [f"Атака №{i}" for i in range(1, len(latencies) + 1)]
    bars = plt.bar(labels, latencies, color="#2b7bba", width=0.5)
    plt.axhline(avg_lat, color="#d9534f", linestyle="--", label=f"Середній час: {avg_lat:.3f} мс")
    plt.title("Час виявлення несанкціонованої команди Modbus TCP (FC=06) системою IDS/IPS")
    plt.ylabel("Час виявлення (мс)")
    plt.ylim(0, max(latencies) * 1.28)
    plt.grid(axis="y", linestyle=":", alpha=0.6)
    plt.legend()

    for bar, lat in zip(bars, latencies):
        plt.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + (max(latencies) * 0.03),
            f"{lat:.3f} мс",
            ha="center",
            va="bottom",
            fontsize=9
        )

    plt.tight_layout()
    plt.savefig("../05_evidence/detection_latency.png", dpi=150)
    print("Графік збережено у ../05_evidence/detection_latency.png")

