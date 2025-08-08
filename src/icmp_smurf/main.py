from parallel_traceroute import parallel_traceroute
from smurf import smurf_attack
from rich.console import Console
from rich.prompt import Prompt
from parallel_ping import parallel_ping
from utils import choose_hosts, get_default_mask, is_valid_ip, calculate_broadcast
from values import hosts, DEFAULT_SMURF_PACKET_COUNT, DEFAULT_SMURF_PACKET_INTERVAL

console = Console()

def main():

    while True:
        action = Prompt.ask("Выберите действие", choices=["ping", "traceroute", "smurf", "q"], default="ping")

        if action == "q":
            break  

        elif action == "ping":
            console.print("[bold underline]Выберите IP для пинга:[/bold underline]")
            selected_hosts = choose_hosts(hosts)
            console.print(f"[bold green]Запуск пинга для:[/bold green] {', '.join(selected_hosts)}")
            parallel_ping(selected_hosts)

        elif action == "traceroute":
            console.print("[bold underline]Выберите IP для traceroute:[/bold underline]")
            selected_hosts = choose_hosts(hosts)
            console.print(f"[bold green]Запуск traceroute для:[/bold green] {', '.join(selected_hosts)}")
            parallel_traceroute(selected_hosts)

        elif action == "smurf":
            target_ip = Prompt.ask("Введите IP атакуемого узла")
            if not is_valid_ip(target_ip):
                console.print("[red]Некорректный IP-адрес[/red]")
                return

            user_broadcast = Prompt.ask(
                "Введите широковещательный адрес (broadcast) или нажмите Enter для автоматического вычисления",
                default=""
            ).strip()

            if user_broadcast:
                if not is_valid_ip(user_broadcast):
                    console.print("[red]Некорректный широковещательный адрес[/red]")
                    return
                broadcast_ip = user_broadcast
            else:
                mask = get_default_mask(target_ip)
                if not mask:
                    console.print("[red]Не удалось определить маску по классу IP[/red]")
                    return
                broadcast_ip = calculate_broadcast(target_ip, mask)

            bfr = f"Введите количество пакетов для отправки (по умолчанию {DEFAULT_SMURF_PACKET_COUNT})"
            count_str = Prompt.ask(bfr, default=str(DEFAULT_SMURF_PACKET_COUNT))
            bfr = f"Введите интервал между пакетами в секундах (по умолчанию {DEFAULT_SMURF_PACKET_INTERVAL})"
            interval_str = Prompt.ask(bfr, default=str(DEFAULT_SMURF_PACKET_INTERVAL))

            try:
                count = int(count_str)
                if count <= 0:
                    raise ValueError()
            except ValueError:
                console.print(f"[red]Некорректное число пакетов. Используется значение по умолчанию: {DEFAULT_SMURF_PACKET_COUNT}[/red]")
                count = DEFAULT_SMURF_PACKET_COUNT

            try:
                interval = float(interval_str)
                if interval < 0:
                    raise ValueError()
            except ValueError:
                console.print(f"[red]Некорректный интервал. Используется значение по умолчанию: {DEFAULT_SMURF_PACKET_INTERVAL}[/red]")
                interval = DEFAULT_SMURF_PACKET_INTERVAL

            bfr = f"[yellow]Запуск Smurf-атаки на {target_ip} через broadcast {broadcast_ip} — {count} пакетов с интервалом {interval} секунд[/yellow]"
            console.print(bfr)

            smurf_attack(target_ip, broadcast_ip, count, interval)


if __name__ == "__main__":
    main()