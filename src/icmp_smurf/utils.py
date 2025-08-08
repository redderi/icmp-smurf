import os
import platform
from rich.console import Console
from rich.prompt import Prompt
from rich.table import Table
import ipaddress

console = Console()

def calculate_checksum(data):
    checksum = 0
    count = 0
    while count < len(data):
        word = (data[count] << 8) + (data[count + 1] if count + 1 < len(data) else 0)
        checksum += word
        count += 2
    while (checksum >> 16):
        checksum = (checksum & 0xFFFF) + (checksum >> 16)
    return ~checksum & 0xFFFF

def is_valid_ip(ip):
    parts = ip.strip().split('.')
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False

def get_default_mask(ip_str):
    first_octet = int(ip_str.split('.')[0])
    if 0 <= first_octet <= 127:
        return '255.0.0.0'   # Class A
    elif 128 <= first_octet <= 191:
        return '255.255.0.0' # Class B
    elif 192 <= first_octet <= 223:
        return '255.255.255.0' # Class C
    else:
        return None

def calculate_broadcast(ip_str, mask_str):
    ip = int(ipaddress.IPv4Address(ip_str))
    mask = int(ipaddress.IPv4Address(mask_str))
    broadcast = ip | (~mask & 0xFFFFFFFF)
    return str(ipaddress.IPv4Address(broadcast))

def choose_hosts(hosts):
    table = Table(title="\nДоступные тестовые IP\n", box=None)
    table.add_column("№", justify="right", style="cyan", no_wrap=True)
    table.add_column("IP адрес", style="green")
    for i, host in enumerate(hosts, 1):
        table.add_row(f"[{str(i)}]", host)
    console.print(table)

    while True:
        choice = Prompt.ask(
            "\nВведите номера и/или IP через запятую, или 'all' для всех"
        )
        choice = choice.strip().lower()
        if choice == "all":
            return hosts

        parts = [p.strip() for p in choice.split(",") if p.strip()]
        selected = []
        invalid = []

        for p in parts:
            if p.isdigit():
                idx = int(p)
                if 1 <= idx <= len(hosts):
                    selected.append(hosts[idx - 1])
                else:
                    invalid.append(p)
            else:
                if is_valid_ip(p):
                    selected.append(p)
                else:
                    invalid.append(p)

        if invalid:
            console.print(f"[red]Некорректные номера или IP: {', '.join(invalid)}[/red]")
            continue
        if selected:
            seen = set()
            unique_selected = []
            for ip in selected:
                if ip not in seen:
                    seen.add(ip)
                    unique_selected.append(ip)
            return unique_selected
        else:
            console.print("[red]Вы не выбрали ни одного корректного IP или номера. Попробуйте снова.[/red]")


def get_default_gateway_ip():
    try:
        system = platform.system().lower()
        if system == 'linux' or system == 'darwin':  
            with os.popen('ip route show default') as f:
                for line in f:
                    if line.startswith('default'):
                        parts = line.split()
                        if 'via' in parts:
                            gw_index = parts.index('via') + 1
                            return parts[gw_index]
            return None
        elif system == 'windows':

            import subprocess
            output = subprocess.check_output("route print 0.0.0.0", shell=True, text=True)
            for line in output.splitlines():
                if '0.0.0.0' in line:
                    parts = line.split()

                    if len(parts) >= 3:
                        return parts[2]
            return None
        else:
            return None
    except Exception:
        return None