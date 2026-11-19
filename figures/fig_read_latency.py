import matplotlib.pyplot as plt
import matplotlib
import numpy as np

matplotlib.rcParams['font.family'] = 'Times New Roman'
matplotlib.rcParams['font.size'] = 12

x = [20, 40, 60, 80, 100]

# Saha et al. 2023 — from their Table 3 read latency
saha = [14.8, 18.01, 25.33, 28.67, 34.23]

# PQ-ABS 2026 — from their Figure 3 proposed line
pqabs = [5.0, 10.0, 12.0, 16.0, 18.0]


# Proposed — measured read latency (20 runs)
proposed = [1.00, 3.20, 5.40, 7.20, 12.00]

fig, ax = plt.subplots(figsize=(8, 5.5))

ax.plot(x, saha, marker='s', linewidth=1.5, markersize=7,
        color='#66CA45', label='Saha et al. [10]')

ax.plot(x, pqabs, marker='D', linewidth=1.5, markersize=7,
        color='#B71111', label='PQ-ABS [12]')

ax.plot(x, proposed, marker='o', linewidth=1.5, markersize=8,
        color='#2844D2', label='Proposed')


ax.set_xlabel('No. of Blocks', fontsize=13)
ax.set_ylabel('Read Latency (Seconds)', fontsize=13)
ax.set_xticks(x)
ax.set_xlim(15, 105)
ax.set_yticks(np.arange(0, 41, 5))
ax.set_ylim(0, 40)
ax.legend(fontsize=11, loc='upper left')
ax.grid(True, alpha=0.3, which='both')
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)

plt.tight_layout()
plt.savefig('fig_read_latency.png', dpi=300,
            bbox_inches='tight')
plt.savefig('fig_read_latency.pdf', bbox_inches='tight')

print("Read Latency Figure saved")
print()
print("Values:")
print(f"Saha:     {saha}")
print(f"PQ-ABS:   {pqabs}")
print(f"Proposed: {proposed}")
print()
print("Key observation:")
print(f"Saha at 100 blocks:     {saha[4]}s")
print(f"PQ-ABS at 100 blocks:   {pqabs[4]}s")
print(f"Proposed at 100 blocks: {proposed[4]}s")
print(f"Improvement over PQ-ABS: {pqabs[4]/proposed[4]:.0f}x faster")
plt.show()