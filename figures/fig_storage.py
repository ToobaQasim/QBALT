import matplotlib.pyplot as plt
import matplotlib
import numpy as np

matplotlib.rcParams['font.family'] = 'Times New Roman'
matplotlib.rcParams['font.size'] = 16

labels = [10, 20, 40, 60, 80, 100, 200, 500, 1000]
x = np.arange(len(labels))

# Without aggregation: each device stores σ_i(512×4) + w_i(256×4) + c_i(256×4) = 4096 bytes
naive = [p * 4096 / 1024 for p in labels]

# With aggregation (updated): σ_agg(512×4=2048 bytes, fixed) + K × w_k*(256×4=1024 bytes per record)
# c_k* is recomputed from w_k* and message during verification, so not stored
aggregate = [(2048 + p * 1024) / 1024 for p in labels]

savings = [(1 - aggregate[i]/naive[i]) * 100
           for i in range(len(labels))]

fig, ax = plt.subplots(figsize=(8, 5.5))

ax.plot(x, naive, marker='s', linewidth=2,
        markersize=7, color='#B71111',
        label='Without Aggregation')

ax.plot(x, aggregate, marker='o', linewidth=2.5,
        markersize=8, color='#2844D2',
        label='Proposed Aggregate')

ax.fill_between(x, aggregate, naive,
                alpha=0.12, color='#B71111')

ax.set_xlabel('No. of IoMT Devices', fontsize=16)
ax.set_ylabel('Blockchain Signature Storage (KB)',
              fontsize=16)
ax.set_xticks(x)
ax.set_xticklabels(labels, fontsize=16)
ax.set_xlim(-0.5, len(labels) - 0.5)
ax.set_ylim(0, 4000)
ax.set_yticks([0, 500, 1000, 1500, 2000, 2500, 3000, 3500, 4000])
ax.legend(fontsize=11, loc='upper left')
ax.grid(True, alpha=0.3)
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)

plt.tight_layout()
plt.savefig('fig_storage.png', dpi=300,
            bbox_inches='tight')
plt.savefig('fig_storage.pdf',
            bbox_inches='tight')

print("Storage figure saved")
print()
print(f"{'Patients':<10} {'Without (KB)':<15} {'With (KB)':<12} {'Saved'}")
print("-" * 45)
for i, p in enumerate(labels):
    print(f"{p:<10} {naive[i]:<15.1f} {aggregate[i]:<12.1f} {savings[i]:.1f}%")
plt.show()