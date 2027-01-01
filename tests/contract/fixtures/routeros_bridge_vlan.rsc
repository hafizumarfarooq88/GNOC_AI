/system identity
set name=rt-demo-01
/interface bridge
add name=bridge1 vlan-filtering=yes
/interface bridge port
add bridge=bridge1 interface=Ethernet1/1 pvid=10
add bridge=bridge1 interface=Ethernet1/2 pvid=10
/interface bridge vlan
add bridge=bridge1 vlan-ids=10 untagged=Ethernet1/1,Ethernet1/2
add bridge=bridge1 vlan-ids=20 tagged=Ethernet1/2
add bridge=bridge1 vlan-ids=30 tagged=Ethernet1/2
