"""Product and technology names that gate x-suffix matches on CT names.

CT logs carry millions of names per hour, and words like daybreak, linebreak
or treescape fit the "<product><suffix>" pattern. For CT-sourced names an
x-suffix match only counts when the product part is one of these. Includes a
few historical "creative" stems (heart, row, zen, ...) that became brands.
"""

CT_PRODUCT_VOCAB = (
    # web servers, proxies, app servers
    "nginx","apache","httpd","iis","tomcat","jetty","jboss","wildfly","weblogic","websphere","glassfish",
    "caddy","haproxy","envoy","traefik","varnish","squid","lighttpd","openresty","gunicorn","proxy",
    # languages, runtimes, frameworks
    "java","jdk","jvm","python","php","perl","ruby","rails","node","nodejs","npm","deno","bun","golang","rust",
    "cargo","dotnet","aspnet","spring","struts","log4j","logback","jackson","django","flask","fastapi","laravel",
    "symfony","react","nextjs","nuxt","angular","vue","svelte","express","electron","wasm","webkit","blink",
    "v8","pypi","maven","gradle","nuget","composer","glibc","libc","musl","openjdk","graalvm","kotlin","swift",
    # operating systems, kernel, core userland
    "linux","kernel","windows","win32","ntfs","macos","ios","ipados","android","ubuntu","debian","redhat","rhel",
    "centos","fedora","suse","alpine","freebsd","openbsd","netbsd","solaris","aix","hpux","vxworks","qnx","zephyr",
    "freertos","systemd","sudo","polkit","pkexec","bash","zsh","shell","busybox","cron","dbus","selinux","apparmor",
    "ebpf","bpf","iouring","netfilter","nftables","iptables","grub","uefi","bios","secureboot","bootloader","shim",
    "initramfs","udev","glib","coreutils","telnetd","inetd","cups","samba","xorg","wayland","gnome","kde",
    # crypto, auth, protocols
    "openssl","libressl","boringssl","gnutls","wolfssl","mbedtls","nss","schannel","tls","ssl","dtls","ssh","openssh",
    "libssh","putty","dropbear","gpg","gnupg","pgp","smime","kerberos","krb5","ntlm","ldap","saml","oauth","oidc",
    "jwt","sso","mfa","totp","fido","webauthn","passkey","radius","tacacs","dns","dnssec","bind","unbound","dnsmasq",
    "dhcp","ntp","snmp","smtp","imap","pop3","ftp","sftp","tftp","http","http2","http3","https","quic","tcp","udp",
    "icmp","ipv4","ipv6","ipsec","ike","ikev2","wireguard","openvpn","vpn","bgp","ospf","mpls","arp","nfs","smb",
    "cifs","rdp","vnc","rpc","grpc","soap","graphql","websocket","mqtt","amqp","coap","sip","rtp","webrtc","upnp",
    "ssdp","mdns","llmnr","netbios","iscsi","nvme","scsi","sata","usb","thunderbolt","pci","pcie","hdmi","nfc",
    "rfid","wifi","wpa","wpa2","wpa3","wps","bluetooth","ble","zigbee","zwave","lora","lorawan","lte","gsm","volte",
    "esim","sim","gps","gnss","can","canbus","aes","rsa","ecdsa","sha1","md5","x509","pki","acme","ocsp",
    # cpu, hardware, firmware
    "cpu","gpu","intel","amd","arm","riscv","x86","ryzen","epyc","xeon","zen","sgx","sev","tdx","trustzone","tpm",
    "bmc","ipmi","ilo","idrac","dram","ddr4","ddr5","ram","row","ssd","nand","firmware","microcode","hypervisor",
    "nvidia","cuda","qualcomm","snapdragon","mediatek","broadcom","realtek","exynos","apple","iphone","ipad",
    "pixel","samsung","huawei","xiaomi","hertz","ret","cache","branch",
    # virtualization, containers, cloud, devops
    "vmware","esxi","vcenter","vsphere","hyperv","kvm","qemu","xen","virtualbox","proxmox","docker","container",
    "containerd","runc","podman","kube","k8s","kubernetes","kubelet","etcd","helm","istio","openshift","rancher",
    "nomad","consul","vault","terraform","ansible","puppet","chef","salt","jenkins","gitlab","github","gitea",
    "bitbucket","git","svn","teamcity","bamboo","argo","argocd","circleci","nexus","artifactory","harbor","sonarqube",
    "aws","ec2","s3","lambda","iam","azure","entra","gcp","gke","eks","aks","cloud","cloudflare","akamai","fastly",
    "openstack","sandbox","vm","serverless",
    # databases, queues, data
    "mysql","mariadb","postgres","postgresql","pgsql","sqlite","mssql","sqlserver","oracle","db2","mongo","mongodb",
    "redis","valkey","memcached","cassandra","couchdb","couchbase","elastic","elasticsearch","opensearch","kibana",
    "logstash","solr","lucene","hadoop","hdfs","spark","kafka","zookeeper","rabbitmq","activemq","nats","pulsar",
    "clickhouse","influxdb","neo4j","snowflake","databricks","airflow","grafana","prometheus","splunk","minio","ceph",
    # enterprise software, collaboration, cms
    "sap","netweaver","hana","salesforce","servicenow","workday","sharepoint","exchange","outlook","office","office365",
    "m365","msword","excel","onedrive","teams","activedirectory","adfs","adcs","azuread","defender","intune","sccm",
    "wsus","powershell","citrix","netscaler","xenapp","ivanti","pulse","pulsesecure","moveit","goanywhere","crushftp",
    "confluence","jira","atlassian","zimbra","roundcube","postfix","exim","sendmail","dovecot","wordpress","drupal",
    "joomla","magento","shopify","woocommerce","typo3","ghost","moodle","nextcloud","owncloud","zoom","slack","webex",
    "signal","whatsapp","telegram","discord","okta","auth0","keycloak","duo","cyberark","lastpass","bitwarden",
    "keepass","veeam","commvault","veritas","zabbix","nagios","solarwinds","manageengine","kaseya","connectwise",
    "screenconnect","teamviewer","anydesk","papercut","adobe","acrobat","coldfusion","pdf","chrome","chromium",
    "firefox","safari","edge","msedge","opera","brave","thunderbird","vscode","intellij","xcode","winrar","7zip",
    "zip","curl","wget","libcurl","ffmpeg","imagemagick","ghostscript","libwebp","libpng","zlib","xz","liblzma",
    "log4net","openoffice","libreoffice",
    # network / security appliances
    "cisco","iosxe","nxos","asa","anyconnect","juniper","junos","fortinet","fortigate","fortios","fortiweb",
    "fortimanager","paloalto","panos","globalprotect","checkpoint","sonicwall","sophos","watchguard","f5","bigip",
    "barracuda","zyxel","dlink","tplink","netgear","asus","mikrotik","routeros","ubiquiti","unifi","aruba","ruckus",
    "meraki","arista","pfsense","opnsense","openwrt","router","firewall","switch","modem","qnap","synology","nas",
    "crowdstrike","sentinelone","trendmicro","kaspersky","mcafee","symantec","zscaler","netskope","snort","suricata",
    # ICS / OT / IoT / automotive
    "scada","plc","hmi","modbus","dnp3","profinet","profibus","opcua","bacnet","ethercat","codesys","siemens",
    "simatic","step7","wincc","schneider","modicon","rockwell","allenbradley","abb","honeywell","emerson","yokogawa",
    "mitsubishi","omron","beckhoff","wago","moxa","ignition","hikvision","dahua","axis","tesla","autosar","obd",
    # AI / ML stack
    "llm","gpt","openai","claude","gemini","copilot","mcp","langchain","ollama","pytorch","tensorflow","huggingface",
    "jupyter","mlflow","ray",
    # historical "creative" stems that became brands
    "heart","ticket","options","click",
)

CT_PRODUCT_VOCAB_SET = frozenset(CT_PRODUCT_VOCAB)

# Common words whose product part is in the vocabulary but which are not
# disclosure names. Extend from what the radar actually sees.
CT_BENIGN_LABELS = frozenset({
    "springbreak", "heartbreak", "cloudbreak", "cloudstorm", "jailbreak",
    "daybreak", "outbreak", "firestorm", "brainstorm", "icebreak",
})
