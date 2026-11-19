import matplotlib.pyplot as plt
import matplotlib
import numpy as np

matplotlib.rcParams['font.family'] = 'Times New Roman'
matplotlib.rcParams['font.size'] = 16

operations = ['Key\nGeneration', 'Signing /\nBlinding',
              'Aggregation', 'Verification', 'Total']

# LCSBHS 2026 — from their Table IV using standard ops
# Keygen: Tisa + 2Tmv = 35.42 + 2(5.32) = 46.06
# Sign: 3Th + 5Tmv + Tisa = 111.79 (signcryption)
# No aggregation
# Verify: 3Th + 2Tmv = 60.41 (unsigncryption)
lcsbhs = [46.06, 111.79, 0, 60.41, 218.26]

# PQPP 2026 — threshold signcryption
# From their Table II execution times
pqpp = [12.0, 40.0, 1.5, 25.0, 78.5]

# PQ-ABS 2026 — from Table V
# sign 6-20ms, verify 1-6ms at 192-bit
pqabs = [8.0, 14.0, 0.8, 4.0, 26.8]

# Proposed — measured on Raspberry Pi 4
proposed = [0.46, 4.12, 3.78, 10.38, 18.74]

x = np.arange(len(operations))
width = 0.2

fig, ax = plt.subplots(figsize=(10, 5.5))

bars1 = ax.bar(x - 1.5*width - 0.03, lcsbhs, width,
               color='#2844D2', label='Sourav et al. [13]',
               edgecolor='black', linewidth=0.5)

bars2 = ax.bar(x - 0.5*width - 0.01, pqpp, width,
               color='#66CA45', label='Li et al. [14]',
               edgecolor='black', linewidth=0.5)

bars3 = ax.bar(x + 0.5*width + 0.01, pqabs, width,
               color='#B71111', label='Ahmad et al. [12]',
               edgecolor='black', linewidth=0.5)

bars4 = ax.bar(x + 1.5*width + 0.03, proposed, width,
               color='#ECC630', label='Proposed',
               edgecolor='black', linewidth=0.5)

for bar, val in zip(bars1, lcsbhs):
    if val > 0:
        ax.text(bar.get_x() + bar.get_width()/2,
                bar.get_height() + 2,
                f'{val:.1f}',
                ha='center', va='bottom', fontsize=12,
                fontweight='bold')

for bar, val in zip(bars2, pqpp):
    if val > 0:
        ax.text(bar.get_x() + bar.get_width()/2,
                bar.get_height() + 2,
                f'{val:.1f}',
                ha='center', va='bottom', fontsize=12,
                fontweight='bold')

for bar, val in zip(bars3, pqabs):
    if val > 0:
        ax.text(bar.get_x() + bar.get_width()/2,
                bar.get_height() + 2,
                f'{val:.1f}',
                ha='center', va='bottom', fontsize=12,
                fontweight='bold')

for bar, val in zip(bars4, proposed):
    if val > 0:
        ax.text(bar.get_x() + bar.get_width()/2,
                bar.get_height() + 2,
                f'{val:.2f}',
                ha='center', va='bottom', fontsize=12,
                fontweight='bold')

ax.set_ylabel('Computational Cost (ms)', fontsize=16)
ax.set_xlabel('Authentication Operations', fontsize=16)
ax.set_xticks(x)
ax.set_xticklabels(operations)
ax.set_ylim(0, 240)
ax.legend(fontsize=16, loc='upper left')
ax.grid(True, alpha=0.3, axis='y')
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)

plt.tight_layout()
plt.savefig('fig_computation_cost_1.png', dpi=300,
            bbox_inches='tight')
plt.savefig('fig_computation_cost_1.pdf',
            bbox_inches='tight')

print("Computation cost figure saved")
print(f"\nTotal costs:")
print(f"  LCSBHS:  {lcsbhs[4]:.2f} ms")
print(f"  PQPP:    {pqpp[4]:.2f} ms")
print(f"  PQ-ABS:  {pqabs[4]:.2f} ms")
print(f"  Proposed: {proposed[4]:.2f} ms")
print(f"\nProposed is {pqabs[4]/proposed[4]:.1f}x faster than PQ-ABS")
print(f"Proposed is {lcsbhs[4]/proposed[4]:.1f}x faster than LCSBHS")
plt.show()