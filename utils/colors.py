"""Color utilities for terminal output"""
from colorama import Fore, Style, init
init(autoreset=True)

class Colors:
    RED = Fore.RED
    GREEN = Fore.GREEN
    YELLOW = Fore.YELLOW
    BLUE = Fore.BLUE
    CYAN = Fore.CYAN
    MAGENTA = Fore.MAGENTA
    BOLD = Style.BRIGHT
    RESET = Style.RESET_ALL
    
    @staticmethod
    def success(text):
        return f"{Fore.GREEN}[+] {text}{Style.RESET_ALL}"
    
    @staticmethod
    def error(text):
        return f"{Fore.RED}[-] {text}{Style.RESET_ALL}"
    
    @staticmethod
    def warning(text):
        return f"{Fore.YELLOW}[!] {text}{Style.RESET_ALL}"
    
    @staticmethod
    def info(text):
        return f"{Fore.CYAN}[*] {text}{Style.RESET_ALL}"
    
    @staticmethod
    def critical(text):
        return f"{Fore.RED}{Style.BRIGHT}[CRITICAL] {text}{Style.RESET_ALL}"
    
    @staticmethod
    def vuln(text):
        return f"{Fore.RED}{Style.BRIGHT}[VULNERABLE] {text}{Style.RESET_ALL}"
    
    @staticmethod
    def header(text):
        return f"{Fore.CYAN}{Style.BRIGHT}{'='*70}\n{text}\n{'='*70}{Style.RESET_ALL}"
