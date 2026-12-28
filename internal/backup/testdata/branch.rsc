# 2026-12-24 23:57:36 by RouterOS 7.24.4
# system id = AAAAAAAAAAA
#
/interface pptp-client
add connect-to=198.51.100.12 name=pptp1 user=u
/interface bridge
add comment=LAN name=bridge-lan vlan-filtering=yes
/interface ethernet
set [ find default-name=ether1 ] disable-running-check=no
set [ find default-name=ether2 ] disable-running-check=no
set [ find default-name=ether3 ] disable-running-check=no
/interface ovpn-client
add connect-to=198.51.100.11 mac-address=FE:4E:02:A3:F5:D1 name=ovpn1 user=u
/interface l2tp-client
add connect-to=198.51.100.8 disabled=no name=l2tp-hq user=branch
/interface sstp-client
add connect-to=198.51.100.9 name=sstp-hq user=branch
/interface pppoe-client
add interface=ether3 name=pppoe-isp user=line42
/interface vrrp
# No IPv4 address!
add authentication=ah interface=bridge-lan name=vrrp1 version=2
/interface wireguard
add listen-port=13231 mtu=1420 name=wg-office
/interface vlan
add interface=bridge-lan name=vlan20-kassa vlan-id=20
/interface list
add name=WAN
add name=LAN
/ip ipsec peer
add address=198.51.100.10/32 name=partner
/ip pool
add name=pool-lan ranges=192.168.88.100-192.168.88.200
/ip dhcp-server
add address-pool=pool-lan interface=bridge-lan lease-time=1d name=dhcp-lan
/ppp profile
add local-address=192.168.89.1 name=vpn-users remote-address=pool-lan
/queue simple
add max-limit=10M/10M name=kassa target=192.168.20.0/24
/routing bgp instance
add as=65001 name=b1
/routing ospf instance
add name=o1 router-id=1.1.1.1
/routing ospf area
add instance=o1 name=a0
/system logging action
add name=syslogsrv remote=192.168.88.40 remote-port=5514 target=remote
/system script
add dont-require-permissions=no name=nightly owner=admin policy=\
    read,write,test source=":log info \"nightly\"\r\
    \n:local t [/system clock get time]\r\
    \n:put \"\$t\""
/user group
add name=office policy="read,winbox,!local,!telnet,!ssh,!ftp,!reboot,!write,!p\
    olicy,!test,!password,!web,!sniff,!sensitive,!api,!romon,!rest-api"
/interface bridge port
add bridge=bridge-lan interface=ether2
add bridge=bridge-lan interface=ether3 pvid=20
/ip neighbor discovery-settings
set discover-interface-list=LAN
/interface bridge vlan
add bridge=bridge-lan tagged=bridge-lan,ether2 untagged=ether3 vlan-ids=20
/interface dot1x client
add eap-methods=eap-peap identity=x interface=ether2
/interface l2tp-server server
set default-profile=vpn-users enabled=yes use-ipsec=yes
/interface list member
add interface=ether1 list=WAN
add interface=bridge-lan list=LAN
add interface=vlan20-kassa list=LAN
/interface wireguard peers
add allowed-address=10.99.0.0/24 endpoint-address=198.51.100.7 endpoint-port=\
    13231 interface=wg-office name=head-office persistent-keepalive=25s \
    public-key="xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
/ip address
add address=192.168.88.1/24 interface=bridge-lan network=192.168.88.0
add address=192.168.20.1/24 interface=vlan20-kassa network=192.168.20.0
add address=10.99.0.2/24 interface=wg-office network=10.99.0.0
/ip dhcp-client
add interface=ether1 name=client1
/ip dhcp-server lease
add address=192.168.88.10 comment="PRN: buh \$1 \"left\"" mac-address=\
    02:00:5E:00:01:10 server=dhcp-lan
/ip dhcp-server network
add address=192.168.88.0/24 dns-server=192.168.88.1 gateway=192.168.88.1
/ip dns
set allow-remote-requests=yes servers=1.1.1.1,9.9.9.9 use-doh-server=\
    https://1.1.1.1/dns-query
/ip dns static
add address=192.168.88.20 name=nas.lan type=A
/ip firewall address-list
add address=10.0.2.0/24 list=mgmt
add address=192.168.88.0/24 list=mgmt
/ip firewall filter
add action=accept chain=input comment="input: established" connection-state=\
    established,related
add action=accept chain=input comment="input: admins" src-address-list=mgmt
add action=accept chain=input comment="input: WireGuard" dst-port=13231 \
    protocol=udp
add action=accept chain=input protocol=icmp
add action=drop chain=input comment="input: drop the rest" in-interface-list=\
    !LAN
add action=fasttrack-connection chain=forward connection-state=\
    established,related
add action=accept chain=forward connection-state=established,related
add action=drop chain=forward connection-nat-state=!dstnat connection-state=\
    new in-interface-list=WAN
/ip firewall mangle
add action=change-mss chain=forward new-mss=clamp-to-pmtu protocol=tcp \
    tcp-flags=syn
/ip firewall nat
add action=masquerade chain=srcnat out-interface-list=WAN
add action=dst-nat chain=dstnat comment="RDP - kassa" dst-port=3389 \
    in-interface-list=WAN protocol=tcp to-addresses=192.168.88.50 to-ports=\
    3389
/ip firewall raw
add action=drop chain=prerouting src-address=203.0.113.66
/ip hotspot user
add name=guest
/ip ipsec identity
add peer=partner
/ip ipsec policy
add dst-address=172.31.0.0/24 peer=partner src-address=192.168.88.0/24 \
    tunnel=yes
/ip route
add comment="to the head office" dst-address=10.50.0.0/16 gateway=10.99.0.1
/ip service
set ftp available-from=10.0.2.0/24
set telnet disabled=yes
set www-ssl certificate=www disabled=no
set winbox available-from=192.168.88.0/24,10.0.2.0/24
/ppp secret
add name=anna profile=vpn-users service=l2tp
add name=boris profile=vpn-users
/radius
add address=192.168.88.30 service=login
/routing bgp connection
add instance=b1 local.role=ebgp name=c1 remote.address=10.99.0.1
/routing ospf interface-template
add area=a0 auth=md5 auth-id=1 interfaces=bridge-lan
/snmp community
add addresses=10.0.2.0/24 name=Lab-snmp-ro security=private
/system clock
set time-zone-name=Europe/Kyiv
/system identity
set name=branch-gw
/system keymat-provider
add disabled=yes key-size=0 name=default qkd-cache-size=0 qkd-certificate=*0 \
    type=qkd
/system logging
add action=syslogsrv topics=info
/system note
set note="branch router" show-at-login=no
/system ntp client
set enabled=yes
/system ntp client servers
add address=192.0.2.123
/system scheduler
add !days interval=1d name=nightly on-event=nightly policy=read,write,test \
    start-date=2026-12-24 start-time=03:00:00
/tool e-mail
set certificate-verification=no from=branch@example.org server=192.0.2.25 \
    user=branch
/tool mac-server
set allowed-interface-list=LAN
/tool netwatch
# Warning: probe waiting startup-delay=5m; 4m31s remaining
add comment=nas host=192.168.88.20 interval=1m type=simple
/tool romon
set enabled=yes