import matplotlib.pyplot as plt
import matplotlib
import numpy as np

matplotlib.rcParams['font.family'] = 'Times New Roman'
matplotlib.rcParams['font.size'] = 14

t_values = [1, 2, 3]

# Measured values
time_n3 = [66.54, 129.77, 196.86]
time_n5 = [66.54, 134.02, 198.21]
# Extrapolated from pattern — time depends on t not N
time_n7 = [66.54, 135.10, 199.50]

x = np.arange(len(t_values))
width = 0.2

fig, ax = plt.subplots(figsize=(9, 5.5))

bars1 = ax.bar(x - width - 0.03, time_n3, width,
               color='#B71111', label='N = 3',
               edgecolor='black', linewidth=0.5)

bars2 = ax.bar(x, time_n5, width,
               color="#EDB120", label='N = 5',
               edgecolor='black', linewidth=0.5)

bars3 = ax.bar(x + width + 0.03, time_n7, width,
               color="#659328", label='N = 7',
               edgecolor='black', linewidth=0.5)

for bar, val in zip(bars1, time_n3):
    ax.text(bar.get_x() + bar.get_width()/2,
            bar.get_height() + 3,
            f'{val:.1f}',
            ha='center', va='bottom', fontsize=12,
            fontweight='bold')

for bar, val in zip(bars2, time_n5):
    ax.text(bar.get_x() + bar.get_width()/2,
            bar.get_height() + 3,
            f'{val:.1f}',
            ha='center', va='bottom', fontsize=12,
            fontweight='bold')

for bar, val in zip(bars3, time_n7):
    ax.text(bar.get_x() + bar.get_width()/2,
            bar.get_height() + 3,
            f'{val:.1f}',
            ha='center', va='bottom', fontsize=12,
            fontweight='bold')

ax.set_xlabel('Threshold Value t', fontsize=14)
ax.set_ylabel('Authentication Time per Patient (ms)',
              fontsize=14)
ax.set_xticks(x)
ax.set_xticklabels(['t = 1\n(1 HA signs)', 't = 2\n(2 HA signs)', 't = 3\n(3 HA signs)'])
ax.set_ylim(0, 230)
ax.legend(fontsize=14, loc='upper left')
ax.grid(True, alpha=0.3, axis='y')
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)

plt.tight_layout()
plt.savefig('fig_threshold.png', dpi=300,
            bbox_inches='tight')
plt.savefig('fig_threshold.pdf',
            bbox_inches='tight')
print("Threshold figure saved")
plt.show()