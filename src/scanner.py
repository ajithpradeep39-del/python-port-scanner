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
            service = COMMON_SERVICES.get(port, "Unknown Service")
            open_ports.append((port, service))

        scanner.close()

    except Exception:
        pass


def save_log(
    target_ip,
    start_port,
    end_port,
    open_ports,
    closed_ports,
    scan_duration,
    scan_time
):
    with open("logs/scan_log.txt", "a") as log_file:
        log_file.write("\n" + "=" * 50 + "\n")
        log_file.write(f"Scan Time: {scan_time}\n")
        log_file.write(f"Target IP: {target_ip}\n")
        log_file.write(f"Port Range: {start_port}-{end_port}\n\n")

        log_file.write("Open Ports:\n")

        if open_ports:
            for port, service in open_ports:
                log_file.write(f"Port {port} ({service})\n")
        else:
            log_file.write("None Found\n")

        log_file.write("\n")
        log_file.write(
            f"Total Ports Scanned: {end_port - start_port + 1}\n"
        )
        log_file.write(f"Open Ports: {len(open_ports)}\n")
        log_file.write(f"Closed Ports: {closed_ports}\n")
        log_file.write(
            f"Scan Duration: {scan_duration:.2f} seconds\n"
        )


def generate_report(
    target_ip,
    start_port,
    end_port,
    open_ports,
    closed_ports,
    scan_duration,
    scan_time
):
    report_filename = datetime.now().strftime(
        "reports/scan_report_%Y%m%d_%H%M%S.txt"
    )

    with open(report_filename, "w") as report_file:
        report_file.write("PORT SCANNER REPORT\n")
        report_file.write("=" * 50 + "\n")
        report_file.write(f"Scan Time: {scan_time}\n")
        report_file.write(f"Target IP: {target_ip}\n")
        report_file.write(f"Port Range: {start_port}-{end_port}\n\n")

        report_file.write("OPEN PORTS\n")
        report_file.write("-" * 30 + "\n")

        if open_ports:
            for port, service in open_ports:
                report_file.write(
                    f"Port {port:<5} ({service})\n"
                )
        else:
            report_file.write("None Found\n")

        report_file.write("\n")
        report_file.write(
            f"Total Ports Scanned: {end_port - start_port + 1}\n"
        )
        report_file.write(f"Open Ports: {len(open_ports)}\n")
        report_file.write(f"Closed Ports: {closed_ports}\n")
        report_file.write(
            f"Scan Duration: {scan_duration:.2f} seconds\n"
        )

    return report_filename


def main():
    print("=" * 60)
    print("           PYTHON PORT SCANNER v1.0")
    print("        Cybersecurity Portfolio Project")
    print("=" * 60)

    target_ip = input("Enter Target IP Address: ").strip()

    if not validate_ip(target_ip):
        print("\nInvalid IP Address.")
        return

    try:
        start_port = int(input("Enter Start Port: "))
        end_port = int(input("Enter End Port: "))

    except ValueError:
        print("\nPorts must be numbers.")
        return

    if start_port < 1 or end_port > 65535:
        print("\nPort range must be between 1 and 65535.")
        return

    if start_port > end_port:
        print("\nStart Port cannot be greater than End Port.")
        return

    print(f"\nTarget IP : {target_ip}")
    print(f"Port Range: {start_port} - {end_port}")
    print("\nScanning...")

    open_ports = []
    threads = []

    start_time = time.time()

    for port in range(start_port, end_port + 1):
        thread = threading.Thread(
            target=scan_port,
            args=(target_ip, port, open_ports)
        )

        threads.append(thread)
        thread.start()

    for thread in threads:
        thread.join()

    end_time = time.time()

    scan_duration = end_time - start_time
    total_ports = end_port - start_port + 1
    closed_ports = total_ports - len(open_ports)

    print("\n" + "=" * 50)
    print("OPEN PORTS")
    print("=" * 50)

    if open_ports:
        for port, service in sorted(open_ports):
            print(f"Port {port:<5} ({service})")
    else:
        print("None Found")

    print("\n" + "=" * 50)
    print("SCAN SUMMARY")
    print("=" * 50)
    print(f"Total Ports Scanned : {total_ports}")
    print(f"Open Ports          : {len(open_ports)}")
    print(f"Closed Ports        : {closed_ports}")
    print(f"Scan Duration       : {scan_duration:.2f} seconds")

    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    save_log(
        target_ip,
        start_port,
        end_port,
        open_ports,
        closed_ports,
        scan_duration,
        scan_time
    )

    report_file = generate_report(
        target_ip,
        start_port,
        end_port,
        open_ports,
        closed_ports,
        scan_duration,
        scan_time
    )

    print("\nLog File    : logs/scan_log.txt")
    print(f"Report File : {report_file}")


if __name__ == "__main__":
    main()