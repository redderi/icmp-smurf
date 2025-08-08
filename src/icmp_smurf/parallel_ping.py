import socket
from statistics import mean
import struct
import threading
import time
import random
from utils import calculate_checksum
from values import ICMP_ECHO_REQUEST, SOCKET_PING_TIMEOUT
from rich.console import Console
from rich.table import Table
from rich import box

console = Console()

def create_icmp_packet(identifier, sequence):
    icmp_type = ICMP_ECHO_REQUEST 
    icmp_code = 0
    checksum = 0
    header = struct.pack("bbHHh", icmp_type, icmp_code, checksum, identifier, sequence)
    checksum = calculate_checksum(header)
    header = struct.pack("bbHHh", icmp_type, icmp_code, socket.htons(checksum), identifier, sequence)
    return header

def ping_host(host, identifier, results, lock):
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        sock.settimeout(SOCKET_PING_TIMEOUT)
    except PermissionError:
        with lock:
            console.print(f"[red]PermissionError: Run as administrator/root to ping {host}[/red]")
        with lock:
            for seq in range(1,5):
                results.append((host, seq, False, None))
        return
    except Exception as e:
        with lock:
            console.print(f"[red]Socket error for {host}: {e}[/red]")
        with lock:
            for seq in range(1,5):
                results.append((host, seq, False, None))
        return

    sequence = 1

    for _ in range(4):
        try:
            time.sleep(random.uniform(0, 0.1))

            packet = create_icmp_packet(identifier, sequence)
            with lock:
                console.print(f"[yellow]Sending ping to [bold]{host}[/bold]: id={identifier}, seq={sequence}[/yellow]")

            try:
                sock.sendto(packet, (host, 0))
            except Exception as e:
                with lock:
                    console.print(f"[red]Send error for {host} seq={sequence}: {e}[/red]")
                results.append((host, sequence, False, None))
                sequence += 1
                continue

            send_time = time.perf_counter()

            end_time = send_time + 2
            found = False

            while time.perf_counter() < end_time:
                try:
                    data, addr = sock.recvfrom(1024, socket.MSG_PEEK)
                    icmp_header = data[20:28]
                    icmp_type, icmp_code, _, pkt_id, pkt_seq = struct.unpack("bbHHh", icmp_header)

                    if icmp_type == 0 and pkt_id == identifier and pkt_seq == sequence and addr[0] == host:
                        data, addr = sock.recvfrom(1024)
                        rtt = (time.perf_counter() - send_time) * 1000
                        with lock:
                            console.print(f"[green]Reply from {host}: seq={sequence} time={rtt:.2f} ms[/green]")
                            results.append((host, sequence, True, rtt))
                        found = True
                        break
                    else:
                        sock.recvfrom(1024)
                except socket.timeout:
                    continue
                except Exception as e:
                    with lock:
                        console.print(f"[red]Receive error for {host} seq={sequence}: {e}[/red]")
                        results.append((host, sequence, False, None))
                    break

            if not found:
                with lock:
                    console.print(f"[red]Request timed out for {host} seq={sequence}[/red]")
                    results.append((host, sequence, False, None))

            sequence += 1
            time.sleep(1)
        except Exception as e:
            with lock:
                console.print(f"[red]Unexpected error for {host} seq={sequence}: {e}[/red]")
            results.append((host, sequence, False, None))
            sequence += 1

    if sock:
        sock.close()

def parallel_ping(hosts):
    threads = []
    results = []
    lock = threading.Lock()

    for i, host in enumerate(hosts):
        try:
            ip = socket.gethostbyname(host)
        except socket.gaierror as e:
            console.print(f"[red]Error resolving host '{host}': {e}[/red]")
            with lock:
                for seq in range(1, 5):
                    results.append((host, seq, False, None))
            continue
        except Exception as e:
            console.print(f"[red]Unexpected error resolving host '{host}': {e}[/red]")
            with lock:
                for seq in range(1, 5):
                    results.append((host, seq, False, None))
            continue

        thread = threading.Thread(target=ping_host, args=(ip, i + 1, results, lock), daemon=True)
        threads.append(thread)
        thread.start()

    for thread in threads:
        thread.join()

    results.sort(key=lambda x: (x[1], x[0]))

    # Таблица результатов пинга
    summary_table = Table(
        title="\n[bold underline blue]Ping Summary[/bold underline blue]",
        box=box.ROUNDED,
        border_style="bright_blue",
        show_lines=True,
        row_styles=["none"],
        header_style="bold bright_white on dark_blue",
    )
    summary_table.add_column("Seq", justify="center", style="magenta", no_wrap=True)
    summary_table.add_column("Host", style="cyan", no_wrap=True, justify="center")
    summary_table.add_column("Status", style="bold yellow", justify="center", no_wrap=True)
    summary_table.add_column("RTT (ms)", justify="right", style="bold green")

    last_seq = None
    for host, seq, success, rtt in results:
        if last_seq is not None and seq != last_seq:
            summary_table.add_row("", "", "", "")

        status = "[green]Success[/green]" if success else "[red]Timeout/Error[/red]"
        rtt_str = f"{rtt:.2f}" if rtt is not None else "-"
        summary_table.add_row(str(seq), host, status, rtt_str)

        last_seq = seq

    console.print(summary_table)

    # Общая статистика по хостам
    from collections import defaultdict
    stats = defaultdict(lambda: {"sent": 0, "received": 0, "rtts": []})
    for host, seq, success, rtt in results:
        stats[host]["sent"] += 1
        if success:
            stats[host]["received"] += 1
            if rtt is not None:
                stats[host]["rtts"].append(rtt)

    stats_table = Table(
        title="\n[bold underline green]Ping Statistics[/bold underline green]",
        box=box.ROUNDED,
        border_style="green",
        show_lines=True,
        header_style="bold green",
        row_styles=["none"]
    )
    stats_table.add_column("Host", style="cyan")
    stats_table.add_column("Sent", justify="right")
    stats_table.add_column("Received", justify="right")
    stats_table.add_column("Lost", justify="right")
    stats_table.add_column("Loss %", justify="right")
    stats_table.add_column("Min RTT (ms)", justify="right")
    stats_table.add_column("Avg RTT (ms)", justify="right")
    stats_table.add_column("Max RTT (ms)", justify="right")

    for host, data in stats.items():
        sent = data["sent"]
        received = data["received"]
        lost = sent - received
        loss_percent = (lost / sent * 100) if sent > 0 else 0
        rtts = data["rtts"]
        min_rtt = min(rtts) if rtts else None
        avg_rtt = mean(rtts) if rtts else None
        max_rtt = max(rtts) if rtts else None
        stats_table.add_row(
            host,
            str(sent),
            str(received),
            str(lost),
            f"{loss_percent:.1f}%",
            f"{min_rtt:.2f}" if min_rtt is not None else "-",
            f"{avg_rtt:.2f}" if avg_rtt is not None else "-",
            f"{max_rtt:.2f}" if max_rtt is not None else "-"
        )

    console.print(stats_table)