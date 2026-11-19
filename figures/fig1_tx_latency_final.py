import matplotlib.pyplot as plt
import matplotlib
import numpy as np

matplotlib.rcParams['font.family'] = 'Times New Roman'
matplotlib.rcParams['font.size'] = 12

x = [20, 40, 60, 80, 100]

# Saha et al. 2023
saha = [19.0, 25.0, 33.0, 36.0, 46.0]

# PQ-ABS figure 4
pqabs = [5.0, 10.0, 12.0, 16.0, 18.0]

# PQPP (Li et al. 2026) Figure 4(a)
pqpp = [2.0, 3.5, 6.0, 8.5, 11.0]

#proposed
proposed = [0.73, 1.04, 1.26, 3.72, 6.72]

fig, ax = plt.subplots(figsize=(8, 5.5))

ax.plot(x, saha, marker='s', linewidth=1.5, markersize=7,
        color="#ECC630", label='Saha et al. [10]')

ax.plot(x, pqabs, marker='D', linewidth=1.5, markersize=7,
        color="#B71111", label='Ahmad et al. [12]')

ax.plot(x, pqpp, marker='^', linewidth=1.5, markersize=7,
        color="#66CA45", label='Li et al. [14]')

ax.plot(x, proposed, marker='o', linewidth=1.5, markersize=8,
        color="#2844D2", label='Proposed')


# Labels
ax.set_xlabel('Number of Users', fontsize=13)
ax.set_ylabel('Transaction Latency (Seconds)', fontsize=13)

# X-axis: ticks every 10 users
ax.set_xticks(np.arange(20, 101, 10))
ax.set_xlim(15, 105)

# Y-axis: normal linear scale, 0–50 seconds
ax.set_yticks(np.arange(0, 51, 5))
ax.set_ylim(0, 50)

# Grid
ax.grid(True, which='major', axis='both', alpha=0.3)

# Remove top and right borders
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)

# Legend
ax.legend(fontsize=11, loc='upper left')

plt.tight_layout()

plt.savefig('fig1_transaction_latency.png',
            dpi=300, bbox_inches='tight')
plt.savefig('fig1_transaction_latency.pdf',
            bbox_inches='tight')

print("Figure 1 saved")
plt.show()