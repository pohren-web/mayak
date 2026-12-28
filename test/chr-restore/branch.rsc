# A router of a branch, as they are in life: what an export carries and what it
# does not. Laid on a throw-away CHR by restore.test.js. ether1 is the only way in
# (QEMU); nothing here is of a real router. Every secret starts with "Lab-".
/system identity set name=branch-gw
/interface bridge add name=bridge-lan vlan-filtering=no comment="LAN"
/interface bridge port add bridge=bridge-lan interface=ether2
/interface bridge port add bridge=bridge-lan interface=ether3 pvid=20
/interface vlan add name=vlan20-kassa interface=bridge-lan vlan-id=20
/interface bridge vlan add bridge=bridge-lan tagged=bridge-lan,ether2 untagged=ether3 vlan-ids=20
/interface bridge set bridge-lan vlan-filtering=yes
/interface list add name=WAN
/interface list add name=LAN
/interface list member add list=WAN interface=ether1
/interface list member add list=LAN interface=bridge-lan
/interface list member add list=LAN interface=vlan20-kassa
/ip address add address=192.168.88.1/24 interface=bridge-lan
/ip address add address=192.168.20.1/24 interface=vlan20-kassa
/ip pool add name=pool-lan ranges=192.168.88.100-192.168.88.200
/ip dhcp-server add name=dhcp-lan interface=bridge-lan address-pool=pool-lan lease-time=1d disabled=no
/ip dhcp-server network add address=192.168.88.0/24 gateway=192.168.88.1 dns-server=192.168.88.1
/ip dhcp-server lease add address=192.168.88.10 mac-address=02:00:5E:00:01:10 server=dhcp-lan comment="PRN: buh \$1 \"left\""
/ip dns set servers=1.1.1.1,9.9.9.9 allow-remote-requests=yes
/ip dns static add name=nas.lan address=192.168.88.20
/interface wireguard add name=wg-office listen-port=13231 private-key="6Jcx6nHZ1jMnZ5T1tTb2q9f8mJ0m4aB6p0c1m2n3b0E="
/interface wireguard peers add interface=wg-office name=head-office public-key="xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=" preshared-key="FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=" endpoint-address=198.51.100.7 endpoint-port=13231 allowed-address=10.99.0.0/24 persistent-keepalive=25s
/ip address add address=10.99.0.2/24 interface=wg-office
/ip route add dst-address=10.50.0.0/16 gateway=10.99.0.1 comment="to the head office"
/ppp profile add name=vpn-users local-address=192.168.89.1 remote-address=pool-lan
/ppp secret add name=anna password=Lab-ppp-anna profile=vpn-users service=l2tp
/ppp secret add name=boris password=Lab-ppp-boris profile=vpn-users
/interface l2tp-server server set enabled=yes use-ipsec=yes ipsec-secret=Lab-l2tp-ipsec default-profile=vpn-users
/interface l2tp-client add name=l2tp-hq connect-to=198.51.100.8 user=branch password=Lab-l2tp-client disabled=no
/interface sstp-client add name=sstp-hq connect-to=198.51.100.9 user=branch password=Lab-sstp-client disabled=yes
/interface pppoe-client add name=pppoe-isp interface=ether3 user=line42 password=Lab-pppoe disabled=yes
/ip ipsec peer add name=partner address=198.51.100.10/32
/ip ipsec identity add peer=partner secret=Lab-ipsec-psk
/ip ipsec policy add src-address=192.168.88.0/24 dst-address=172.31.0.0/24 peer=partner tunnel=yes
/snmp community add name=Lab-snmp-ro addresses=10.0.2.0/24
/radius add address=192.168.88.30 secret=Lab-radius service=login
/tool e-mail set server=192.0.2.25 from=branch@example.org user=branch password=Lab-mail
/system ntp client set enabled=yes
/system ntp client servers add address=192.0.2.123
/system logging action add name=syslogsrv target=remote remote=192.168.88.40 remote-port=5514
/system logging add topics=info action=syslogsrv
/system script add name=nightly policy=read,write,test source=":log info \"nightly\"\r\n:local t [/system clock get time]\r\n:put \"\$t\""
/system scheduler add name=nightly interval=1d start-time=03:00:00 on-event=nightly policy=read,write,test
/queue simple add name=kassa target=192.168.20.0/24 max-limit=10M/10M
/ip firewall address-list add list=mgmt address=10.0.2.0/24
/ip firewall address-list add list=mgmt address=192.168.88.0/24
/ip firewall filter add chain=input action=accept connection-state=established,related comment="input: established"
/ip firewall filter add chain=input action=accept src-address-list=mgmt comment="input: admins"
/ip firewall filter add chain=input action=accept protocol=udp dst-port=13231 comment="input: WireGuard"
/ip firewall filter add chain=input action=accept protocol=icmp
/ip firewall filter add chain=input action=drop in-interface-list=!LAN comment="input: drop the rest"
/ip firewall filter add chain=forward action=fasttrack-connection connection-state=established,related
/ip firewall filter add chain=forward action=accept connection-state=established,related
/ip firewall filter add chain=forward action=drop connection-state=new connection-nat-state=!dstnat in-interface-list=WAN
/ip firewall nat add chain=srcnat action=masquerade out-interface-list=WAN
/ip firewall nat add chain=dstnat action=dst-nat protocol=tcp dst-port=3389 in-interface-list=WAN to-addresses=192.168.88.50 to-ports=3389 comment="RDP - kassa"
/ip firewall mangle add chain=forward action=change-mss protocol=tcp tcp-flags=syn new-mss=clamp-to-pmtu passthrough=yes
/ip firewall raw add chain=prerouting action=drop src-address=203.0.113.66
/ip service set telnet disabled=yes
/ip service set ftp address=10.0.2.0/24
/ip service set winbox address=192.168.88.0/24,10.0.2.0/24
/ip neighbor discovery-settings set discover-interface-list=LAN
/tool mac-server set allowed-interface-list=LAN
/tool netwatch add host=192.168.88.20 interval=1m comment="nas"
/system clock set time-zone-name=Europe/Kyiv
/system note set note="branch router" show-at-login=no
/ip hotspot user add name=guest password=Lab-hotspot
/interface vrrp add interface=bridge-lan name=vrrp1 version=2 authentication=ah password=Labvrrp1
/interface ovpn-client add name=ovpn1 connect-to=198.51.100.11 user=u password=Lab-ovpn disabled=yes
/routing ospf instance add name=o1 router-id=1.1.1.1
/routing ospf area add name=a0 instance=o1
/routing ospf interface-template add area=a0 interfaces=bridge-lan auth=md5 auth-key=Lab-ospf auth-id=1
/routing bgp instance add name=b1 as=65001
/routing bgp connection add name=c1 instance=b1 remote.address=10.99.0.1 local.role=ebgp tcp-md5-key=Lab-bgp
/snmp community add name=v3 addresses=10.0.2.0/24 security=private authentication-password=Lab-snmp-auth encryption-password=Lab-snmp-enc
/certificate add name=vpn common-name=branch.test days-valid=3650
/certificate sign vpn
/interface sstp-server server set certificate=vpn
