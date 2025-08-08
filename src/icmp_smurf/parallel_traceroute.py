import socket
import struct
import time
import threading
from utils import calculate_checksum, get_default_gateway_ip
from values import ICMP_DEST_UNREACH, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, ICMP_TIME_EXCEEDED
from rich.console import Console
from rich.table import Table
from rich import box

console = Console()

def create_packet_with_time(identifier, sequence, send_time):
    header = struct.pack('bbHHh', ICMP_ECHO_REQUEST, 0, 0, identifier, sequence)
    data = struct.pack('d', send_time)
    chksum = calculate_checksum(header + data)
    header = struct.pack('bbHHh', ICMP_ECHO_REQUEST, 0, socket.htons(chksum), identifier, sequence)
    return header + data

def parse_packet(data):
    ip_header_len = (data[0] & 0x0F) * 4
    icmp_header = data[ip_header_len:ip_header_len+8]
    icmp_type, code, chksum, pkt_id, pkt_seq = struct.unpack('bbHHh', icmp_header)
    icmp_data = data[ip_header_len+8:]
    return icmp_type, code, pkt_id, pkt_seq, icmp_data

def traceroute_host(host, max_hops, timeout, results, lock):
    try:
        dest_addr = socket.gethostbyname(host)
    except socket.gaierror:
        with lock:
            for ttl in range(1, max_hops + 1):
                results.append((host, ttl, "*", None, "Host not found"))
        return

    gateway_ip = get_default_gateway_ip()
    console.print(f"[yellow]Default gateway: {gateway_ip}[/yellow]")  # Отладка

    identifier = threading.get_ident() & 0xFFFF
    sequence = 1
    last_reachable_addr = None
    last_ttl = 0
    finished = False

    for ttl in range(1, max_hops + 1):
        if finished:
            with lock:
                results.append((host, ttl, "-", None, "Completed"))
            continue

        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as recv_socket, \
             socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as send_socket:

            recv_socket.settimeout(timeout)
            recv_socket.bind(("", 0))
            send_socket.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)

            send_time = time.time()
            packet = create_packet_with_time(identifier, sequence, send_time)

            try:
                send_socket.sendto(packet, (dest_addr, 0))
                console.print(f"[blue]Sent packet to {host}: TTL={ttl}, id={identifier}, seq={sequence}[/blue]")
            except PermissionError:
                with lock:
                    console.print("[red]Нужны права администратора/root для raw socket![/red]")
                return
            except Exception as e:
                with lock:
                    results.append((host, ttl, "*", None, f"Send error: {e}"))
                return

            addr = None
            rtt = None
            status = None

            try:
                data, curr_addr = recv_socket.recvfrom(1024)
                rcv_time = time.time()
                addr = curr_addr[0]

                icmp_type, code, pkt_id, pkt_seq, icmp_data = parse_packet(data)
                

                if icmp_type == ICMP_TIME_EXCEEDED:
                    status = "TTL expired"
                    rtt = (rcv_time - send_time) * 1000
                elif icmp_type == ICMP_ECHO_REPLY and pkt_id == identifier and pkt_seq == sequence:
                    if addr == dest_addr:  # Только конечный узел
                        if len(icmp_data) >= 8:
                            sent_timestamp = struct.unpack('d', icmp_data[:8])[0]
                            rtt = (rcv_time - sent_timestamp) * 1000
                        else:
                            rtt = (rcv_time - send_time) * 1000
                        status = "Destination reached"
                        finished = True
                    else:
                        status = f"Unexpected ECHO_REPLY from {addr}"
                        rtt = (rcv_time - send_time) * 1000
                elif icmp_type == ICMP_DEST_UNREACH:
                    status = "Destination unreachable"
                    finished = True
                else:
                    status = f"ICMP type {icmp_type} code {code}"
                    rtt = (rcv_time - send_time) * 1000

            except socket.timeout:
                status = "Request timed out"
                addr = "*"
            except Exception as e:
                status = f"Recv error: {e}"
                addr = "*"

            if addr not in (None, "*", "-"):
                last_reachable_addr = addr
                last_ttl = ttl

            with lock:
                rtt_str = f"{rtt:.2f} ms" if rtt is not None else "-"
                # Отображаем IP роутера в скобках для 127.0.0.1, если хост не localhost
                if addr == "127.0.0.1" and dest_addr != "127.0.0.1" and gateway_ip:
                    display_addr = f"127.0.0.1 ({gateway_ip})"
                else:
                    display_addr = addr
                console.print(f"[blue][{host} TTL={ttl}][/blue] {display_addr} - {status} - RTT: {rtt_str}")
                results.append((host, ttl, display_addr, rtt, status))

            sequence += 1
            time.sleep(0.5)

    with lock:
        results.append((host, "Summary", last_reachable_addr or "-", last_ttl, "Completed"))



def parallel_traceroute(hosts, max_hops=30, timeout=2):
    threads = []
    results = []
    lock = threading.Lock()

    for host in hosts:
        thread = threading.Thread(target=traceroute_host, args=(host, max_hops, timeout, results, lock), daemon=True)
        threads.append(thread)
        thread.start()

    for thread in threads:
        thread.join()

    summary_rows = [r for r in results if r[1] == "Summary"]
    trace_rows = [r for r in results if r[1] != "Summary"]

    from collections import defaultdict
    grouped = defaultdict(list)
    for rec in trace_rows:
        grouped[rec[0]].append(rec)

    filtered_rows = []
    for host, records in grouped.items():
        records.sort(key=lambda x: x[1])
        last_index = None
        for i, rec in enumerate(records):
            status = rec[4].lower()
            if "destination reached" in status or "host not found" in status:
                last_index = i
                break
        if last_index is not None:
            filtered_rows.extend(records[:last_index+1])
        else:
            filtered_rows.extend(records)

    filtered_rows.sort(key=lambda x: (x[0], x[1]))

    table = Table(
        title="\n[bold underline blue]Traceroute Results[/bold underline blue]\n",
        box=box.ROUNDED,
        border_style="bright_blue",
        show_lines=True,
        header_style="bold bright_white on dark_blue",
        row_styles=["none"]
    )
    table.add_column("Host", style="cyan", no_wrap=True)
    table.add_column("Hop (TTL)", justify="right", style="magenta", no_wrap=True)
    table.add_column("Address", style="green")
    table.add_column("RTT (ms)", justify="right", style="bold green")
    table.add_column("Status", style="yellow")

    current_host = None
    for host, ttl, addr, rtt, status in filtered_rows:
        if host != current_host:
            if current_host is not None:
                table.add_row("", "", "", "", "") 
            current_host = host
        rtt_str = f"{rtt:.2f}" if rtt is not None else "-"
        table.add_row(host, str(ttl), addr, rtt_str, status)

    if summary_rows:
        summary_table = Table(
            title="\n[bold underline green]Summary per Host[/bold underline green]\n",
            box=box.ROUNDED,
            border_style="green",
            show_lines=True,
            header_style="bold green",
            row_styles=["none"]
        )
        summary_table.add_column("Host", style="cyan")
        summary_table.add_column("Last reachable node", style="green")
        summary_table.add_column("Max hops reached", justify="right")
        summary_table.add_column("Status", style="yellow")

        for host, _, last_node, max_hops_reached, status in summary_rows:
            summary_table.add_row(host, last_node, str(max_hops_reached), status)

        console.print(summary_table)

    console.print(table)
