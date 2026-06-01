import tkinter as tk
from tkinter import scrolledtext, filedialog
import ipaddress
import socket
import threading
import time
from datetime import datetime

COMMON_SERVICES = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP"
}

last_report = ""


def validate_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def scan_port(target_ip, port, open_ports):
    try:
        scanner = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        scanner.settimeout(0.5)

        result = scanner.connect_ex((target_ip, port))

        if result == 0:
            service = COMMON_SERVICES.get(
                port,
                "Unknown Service"
            )

            open_ports.append(
                (port, service)
            )

        scanner.close()

    except Exception:
        pass


def export_report():
    global last_report

    if not last_report:
        return

    file_path = filedialog.asksaveasfilename(
        defaultextension=".txt",
        filetypes=[("Text Files", "*.txt")]
    )

    if file_path:
        with open(file_path, "w") as file:
            file.write(last_report)


def start_scan():
    global last_report

    results_box.delete(1.0, tk.END)

    target_ip = ip_entry.get().strip()

    if not validate_ip(target_ip):
        results_box.insert(
            tk.END,
            "Invalid IP Address\n"
        )
        return

    try:
        start_port = int(start_port_entry.get())
        end_port = int(end_port_entry.get())

    except ValueError:
        results_box.insert(
            tk.END,
            "Ports must be numbers\n"
        )
        return

    if start_port < 1 or end_port > 65535:
        results_box.insert(
            tk.END,
            "Port range must be between 1 and 65535\n"
        )
        return

    if start_port > end_port:
        results_box.insert(
            tk.END,
            "Start Port cannot be greater than End Port\n"
        )
        return

    open_ports = []
    threads = []

    start_time = time.time()

    results_box.insert(
        tk.END,
        f"Target IP : {target_ip}\n"
    )

    results_box.insert(
        tk.END,
        f"Port Range: {start_port}-{end_port}\n\n"
    )

    results_box.insert(
        tk.END,
        "Scanning...\n\n"
    )

    for port in range(start_port, end_port + 1):
        thread = threading.Thread(
            target=scan_port,
            args=(
                target_ip,
                port,
                open_ports
            )
        )

        threads.append(thread)
        thread.start()

    for thread in threads:
        thread.join()

    scan_duration = time.time() - start_time

    total_ports = end_port - start_port + 1
    closed_ports = total_ports - len(open_ports)

    report = ""
    report += "=" * 50 + "\n"
    report += "OPEN PORTS\n"
    report += "=" * 50 + "\n"

    if open_ports:
        for port, service in sorted(open_ports):
            report += f"Port {port:<5} ({service})\n"
    else:
        report += "None Found\n"

    report += "\n"
    report += "=" * 50 + "\n"
    report += "SCAN SUMMARY\n"
    report += "=" * 50 + "\n"
    report += f"Total Ports Scanned : {total_ports}\n"
    report += f"Open Ports          : {len(open_ports)}\n"
    report += f"Closed Ports        : {closed_ports}\n"
    report += f"Scan Duration       : {scan_duration:.2f} seconds\n"
    report += f"Scan Time           : {datetime.now()}\n"

    last_report = report

    results_box.insert(
        tk.END,
        report
    )


root = tk.Tk()

root.title("Python Port Scanner")

root.geometry("800x600")

title_label = tk.Label(
    root,
    text="Python Port Scanner",
    font=("Arial", 18, "bold")
)
title_label.pack(pady=10)

ip_label = tk.Label(
    root,
    text="Target IP Address"
)
ip_label.pack()

ip_entry = tk.Entry(
    root,
    width=40
)
ip_entry.pack(pady=5)

start_port_label = tk.Label(
    root,
    text="Start Port"
)
start_port_label.pack()

start_port_entry = tk.Entry(
    root,
    width=20
)
start_port_entry.pack(pady=5)

end_port_label = tk.Label(
    root,
    text="End Port"
)
end_port_label.pack()

end_port_entry = tk.Entry(
    root,
    width=20
)
end_port_entry.pack(pady=5)

scan_button = tk.Button(
    root,
    text="Start Scan",
    command=start_scan
)
scan_button.pack(pady=5)

export_button = tk.Button(
    root,
    text="Export Report",
    command=export_report
)
export_button.pack(pady=5)

results_box = scrolledtext.ScrolledText(
    root,
    width=90,
    height=20
)

results_box.pack(
    padx=10,
    pady=10
)

root.mainloop()