import tkinter as tk
from tkinter import ttk, filedialog
from sniffer import start_sniffing, stop_sniffing
import matplotlib.pyplot as plt

packets = []
proto_count = {"TCP": 0, "UDP": 0, "OTHER": 0}

def update_table(data):
    packets.append(data)

    proto_count[data["proto"]] += 1

    tree.insert("", "end", values=(data["count"], data["src"], data["dst"], data["proto"]))

def start():
    start_sniffing(update_table, filter_var.get())

def stop():
    stop_sniffing()

def save_logs():
    file = filedialog.asksaveasfilename(defaultextension=".txt")
    with open(file, "w") as f:
        for p in packets:
            f.write(str(p) + "\n")

def show_graph():
    plt.bar(proto_count.keys(), proto_count.values())
    plt.title("Protocol Distribution")
    plt.show()

# GUI
root = tk.Tk()
root.title("Advanced Network Sniffer")
root.geometry("700x500")

# Controls
frame = tk.Frame(root)
frame.pack(pady=10)

filter_var = tk.StringVar(value="ALL")

tk.Label(frame, text="Filter:").grid(row=0, column=0)

ttk.Combobox(frame, textvariable=filter_var, values=["ALL", "TCP", "UDP"]).grid(row=0, column=1)

tk.Button(frame, text="Start", command=start).grid(row=0, column=2, padx=5)
tk.Button(frame, text="Stop", command=stop).grid(row=0, column=3, padx=5)
tk.Button(frame, text="Save Logs", command=save_logs).grid(row=0, column=4, padx=5)
tk.Button(frame, text="Show Graph", command=show_graph).grid(row=0, column=5, padx=5)

# Table
columns = ("No", "Source", "Destination", "Protocol")
tree = ttk.Treeview(root, columns=columns, show="headings")

for col in columns:
    tree.heading(col, text=col)

tree.pack(fill="both", expand=True)

root.mainloop()