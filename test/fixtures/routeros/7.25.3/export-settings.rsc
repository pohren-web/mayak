# 2026-12-25 12:30:29 by RouterOS 7.25.3
# system id = MASKED
#
/interface list
add name=mvWAN
add name=mvLAN
/ip proxy
set enabled=yes
/ip service
set ftp disabled=yes
set ssh available-from=0.0.0.0/0
set telnet disabled=yes
set www-ssl certificate=www disabled=no
set winbox available-from=192.0.2.0/24,198.51.100.7/32
set api disabled=yes
/ip socks
set enabled=yes
/interface ethernet
set [ find default-name=ether1 ] disable-running-check=no
set [ find default-name=ether2 ] disable-running-check=no
set [ find default-name=ether3 ] disable-running-check=no
/interface wireguard
add listen-port=13999 mtu=1420 name=mv-wg
/interface l2tp-server server
set enabled=yes use-ipsec=required
/interface list member
add interface=ether1 list=mvWAN
/interface pptp-server server
# PPTP connections are considered unsafe, it is suggested to use a more modern VPN protocol instead
set enabled=yes
/interface sstp-server server
set enabled=yes port=14443
/interface wireguard peers
add allowed-address=192.0.2.50/32 !client-listen-port comment="mv peer" \
    interface=mv-wg name=peer1 public-key=\
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="
/ip dhcp-client
add interface=ether1 name=client1
/ip dns
set allow-remote-requests=yes servers=192.0.2.1
/ip firewall filter
add action=accept chain=input comment="mv one" connection-state=\
    established,related,untracked
add action=drop chain=input comment="mv two" dst-port=9 in-interface-list=\
    mvLAN protocol=tcp
add action=drop chain=forward comment="mv three" connection-state=invalid
/ip firewall nat
add action=dst-nat chain=dstnat comment="mv camera" dst-port=8000 \
    in-interface-list=mvWAN protocol=tcp to-addresses=192.0.2.9 to-ports=80
/ipv6 firewall filter
add action=accept chain=input comment="mv six" protocol=icmpv6
add action=drop chain=input comment="mv seven" in-interface-list=mvLAN
/ppp secret
add name=mv-anna service=l2tp
add disabled=yes name=mv-off
/snmp community
add addresses=0.0.0.0/0 name=mayak-lab
/snmp
set enabled=yes
/system scheduler
add !days interval=1d name=mv-daily on-event=":log info mv" policy=\
    ftp,reboot,read,write,policy,test,password,sniff,sensitive,romon \
    start-date=2026-12-25 start-time=12:30:27
/system script
add dont-require-permissions=no name=mv-script owner=admin policy=\
    ftp,reboot,read,write,policy,test,password,sniff,sensitive,romon source=\
    ":log info mv"
/system logging action
add name=mvremote remote=192.0.2.8 target=remote
/system logging
add action=mvremote topics=info
/user group
add name=mayak-ro policy="ssh,read,test,web,api,rest-api,!local,!telnet,!ftp,!\
    reboot,!write,!policy,!winbox,!password,!sniff,!sensitive,!romon"
add name=mayak-rw policy="ssh,reboot,read,write,test,web,api,rest-api,!local,!\
    telnet,!ftp,!policy,!winbox,!password,!sniff,!sensitive,!romon"
add name=mayak-up policy="ssh,reboot,read,write,policy,test,web,api,rest-api,!\
    local,!telnet,!ftp,!winbox,!password,!sniff,!sensitive,!romon"
/system keymat-provider
add disabled=yes key-size=0 name=default qkd-cache-size=0 qkd-certificate=*0 \
    type=qkd
