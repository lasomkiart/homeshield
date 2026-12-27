@echo off
title HomeShield - Emergency DNS Restore (DHCP)
echo [HomeShield] Stopping any lingering DNS server...
taskkill /F /IM homeshield-cli.exe >nul 2>&1
echo [HomeShield] Restoring Windows DNS (IPv4 + IPv6) to Automatic (DHCP)...
netsh interface ip set dns name="Ethernet" dhcp >nul 2>&1
netsh interface ip set dns name="Wi-Fi" dhcp >nul 2>&1
netsh interface ipv6 set dnsservers name="Ethernet" dhcp >nul 2>&1
netsh interface ipv6 set dnsservers name="Wi-Fi" dhcp >nul 2>&1
ipconfig /flushdns >nul 2>&1
echo [HomeShield] Done! Internet DNS (IPv4 + IPv6) has been restored to Automatic (DHCP).
pause
