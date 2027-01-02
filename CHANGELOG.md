# Changelog

## [2.1.1](https://github.com/sshuttle/sshuttle/compare/v2.1.0...v2.1.1) (2027-01-02)


### Bug Fixes

* close failed DNS proxy socket in callback ([#1406](https://github.com/sshuttle/sshuttle/issues/1406)) ([9ec1d44](https://github.com/sshuttle/sshuttle/commit/9ec1d444567d1bb9cfc604ebb042a4756c76b112))
* close systemd notify socket and skip creating it without a message ([#1400](https://github.com/sshuttle/sshuttle/issues/1400)) ([7bd610a](https://github.com/sshuttle/sshuttle/commit/7bd610a2c23a8fbb0eb5a6bbad1ca3a892914f94))
* don't cut off UDP packets larger than 4096 bytes ([#1389](https://github.com/sshuttle/sshuttle/issues/1389)) ([1e1e3f7](https://github.com/sshuttle/sshuttle/commit/1e1e3f74f62ea4fdb56df5d86a75f55cb7748ada))
* don't fail on a subnet file that isn't valid UTF-8 ([#1367](https://github.com/sshuttle/sshuttle/issues/1367)) ([f7b99df](https://github.com/sshuttle/sshuttle/commit/f7b99dfb218f20091c408075cab553daeabf7b6e))
* drop empty entries when parsing --seed-hosts ([#1401](https://github.com/sshuttle/sshuttle/issues/1401)) ([f9517bd](https://github.com/sshuttle/sshuttle/commit/f9517bd0690b6673b99338dcc620274aea47cd5b))
* drop the zone id of a link-local nameserver from nat and tproxy rules ([#1399](https://github.com/sshuttle/sshuttle/issues/1399)) ([eaf10da](https://github.com/sshuttle/sshuttle/commit/eaf10daf5c25a963cc3be26ba63334c7634031ab))
* exit cleanly when the --listen address can't be used ([#1387](https://github.com/sshuttle/sshuttle/issues/1387)) ([dc7a918](https://github.com/sshuttle/sshuttle/commit/dc7a918b08f513fb54a573638ed4fa3358b2e4be))
* guard MuxWrapper cleanup and peername lookup on failed init ([#1388](https://github.com/sshuttle/sshuttle/issues/1388)) ([7c2f76e](https://github.com/sshuttle/sshuttle/commit/7c2f76ee1f810e86dd5e590499c5a0bdcbbd2df8))
* handle channel exhaustion for DNS/UDP ([#1376](https://github.com/sshuttle/sshuttle/issues/1376)) ([c2eea2f](https://github.com/sshuttle/sshuttle/commit/c2eea2f6f97d26a175c85381dc6bf0266adbc679))
* ignore empty --ns-hosts entries ([#1375](https://github.com/sshuttle/sshuttle/issues/1375)) ([bdcef76](https://github.com/sshuttle/sshuttle/commit/bdcef7633e7815fd105d5b97740e6b5e15db8c92))
* keep a lone quote character in strip_quotes ([#1402](https://github.com/sshuttle/sshuttle/issues/1402)) ([a3f2063](https://github.com/sshuttle/sshuttle/commit/a3f20630919445a9492fe298d5610fd418bb3f00))
* keep the server running when it has no IPv6 ([#1407](https://github.com/sshuttle/sshuttle/issues/1407)) ([ffdbb3a](https://github.com/sshuttle/sshuttle/commit/ffdbb3a55468da08f9a1172ab2528292471d3dcd))
* pass on connection resets from the remote end ([#1398](https://github.com/sshuttle/sshuttle/issues/1398)) ([ecaf58f](https://github.com/sshuttle/sshuttle/commit/ecaf58f3ff2b1cc9a462c540e176d6a8bf6a76e5))
* raise Fatal for mismatched brackets in parse_hostport ([#1405](https://github.com/sshuttle/sshuttle/issues/1405)) ([5426c02](https://github.com/sshuttle/sshuttle/commit/5426c02ff5c94915ee63e2ea025441b30adfd564))
* reject a latency buffer size below 1 ([#1394](https://github.com/sshuttle/sshuttle/issues/1394)) ([f643c7e](https://github.com/sshuttle/sshuttle/commit/f643c7eef6c05b07f470c06b00709b8bc982e087))
* reject mismatched brackets in IPv6 subnet specs ([#1403](https://github.com/sshuttle/sshuttle/issues/1403)) ([91a8f8a](https://github.com/sshuttle/sshuttle/commit/91a8f8a8a5c18e41b0539e1497e6e31b6d5d867a))
* skip netsh route table headers ([#1378](https://github.com/sshuttle/sshuttle/issues/1378)) ([dbf15b9](https://github.com/sshuttle/sshuttle/commit/dbf15b9783fc714874884171b3b01aac8df23b5f))
* survive a failed UDP recvfrom ([#1377](https://github.com/sshuttle/sshuttle/issues/1377)) ([1d38af7](https://github.com/sshuttle/sshuttle/commit/1d38af7d21bdcc0efd2ac31d64b274a03df6cc21))
* **tproxy:** reuse bound listener socket when send_udp hits EADDRINUSE ([#1383](https://github.com/sshuttle/sshuttle/issues/1383)) ([571c667](https://github.com/sshuttle/sshuttle/commit/571c6677932ed47670cbdd52ffe85a19163d7e88))
* use ss in hostwatch when the server has no netstat ([#1384](https://github.com/sshuttle/sshuttle/issues/1384)) ([4e074fe](https://github.com/sshuttle/sshuttle/commit/4e074fef7b44543f2a466b314f5552be6e165a6f)), refs [#350](https://github.com/sshuttle/sshuttle/issues/350)
* use the --ssh-cmd options to find the SSH endpoint to exclude ([#1380](https://github.com/sshuttle/sshuttle/issues/1380)) ([7dc6265](https://github.com/sshuttle/sshuttle/commit/7dc626583da510a867a1f1c90f2b9bc6ea115292))
* validate IPv4 addresses in hostwatch ([#1404](https://github.com/sshuttle/sshuttle/issues/1404)) ([c39b821](https://github.com/sshuttle/sshuttle/commit/c39b821d9580844fc498b3fa728623115da7b7ff))


### Performance Improvements

* accept bursts of new connections without a 1 s delay ([#1390](https://github.com/sshuttle/sshuttle/issues/1390)) ([e12a655](https://github.com/sshuttle/sshuttle/commit/e12a655d68632e4c1cbb3145e86771cb0a37e9c9))
* do less work for idle tunneled connections ([#1393](https://github.com/sshuttle/sshuttle/issues/1393)) ([ff4e663](https://github.com/sshuttle/sshuttle/commit/ff4e663026d8fe8391859e4026a5772916424862))
* do not poll stdin for every known host each second ([#1396](https://github.com/sshuttle/sshuttle/issues/1396)) ([a01b1cd](https://github.com/sshuttle/sshuttle/commit/a01b1cdaebb56569d2c23ff87a093ee188a0c8fa))
* let latency control send while PINGs are in flight ([#1392](https://github.com/sshuttle/sshuttle/issues/1392)) ([22cf419](https://github.com/sshuttle/sshuttle/commit/22cf419ccca4f424f66057a08392a0c967561ea7))
* parse mux packets without copying the rest of the buffer ([#1395](https://github.com/sshuttle/sshuttle/issues/1395)) ([737836d](https://github.com/sshuttle/sshuttle/commit/737836dbc1053675e60db95dfa0db40ebd50fceb))
* set TCP_NODELAY on tunneled connections ([#1391](https://github.com/sshuttle/sshuttle/issues/1391)) ([7ab5384](https://github.com/sshuttle/sshuttle/commit/7ab5384714aeb112d386af068ef0cba38e730ee1))


### Documentation

* explain how to use passphrase-protected SSH keys ([#1371](https://github.com/sshuttle/sshuttle/issues/1371)) ([7e624dc](https://github.com/sshuttle/sshuttle/commit/7e624dc90e02b917c19ce375eef1a3a4eb539e01))

## [2.1.0](https://github.com/sshuttle/sshuttle/compare/v2.0.0...v2.1.0) (2026-12-15)


### Features

* Add an option to skip systemd DNS cache flushing ([#1287](https://github.com/sshuttle/sshuttle/issues/1287)) ([ff533a6](https://github.com/sshuttle/sshuttle/commit/ff533a690a83693cc7f5d68f6f61fc300223a8ba))
* **auto-exclude:** improve remote host exclusion handling ([#1340](https://github.com/sshuttle/sshuttle/issues/1340)) ([825f60f](https://github.com/sshuttle/sshuttle/commit/825f60ff95f6c5c9dd26f8e194cfd3e6eb43419b))
* expand --group to utilizie iptables  --suppl-groups ([#1285](https://github.com/sshuttle/sshuttle/issues/1285)) ([208f215](https://github.com/sshuttle/sshuttle/commit/208f215ffcec650f4d19f321d023d0b3c9aef854))


### Bug Fixes

* accept an option and its value on one config file line ([#1308](https://github.com/sshuttle/sshuttle/issues/1308)) ([9261031](https://github.com/sshuttle/sshuttle/commit/92610316ce9a7f1ca3152ff52b91cf0d1d88a733)), closes [#302](https://github.com/sshuttle/sshuttle/issues/302)
* accept IPv6 subnets written with an embedded IPv4 address ([#1359](https://github.com/sshuttle/sshuttle/issues/1359)) ([d47c7a5](https://github.com/sshuttle/sshuttle/commit/d47c7a59704c1732b0594c8c9e8806b3f073e6d4))
* accept one-character namespace names and segments ([#1322](https://github.com/sshuttle/sshuttle/issues/1322)) ([f56f371](https://github.com/sshuttle/sshuttle/commit/f56f37119d4b83e723e2e3c830e04558de0c9068))
* adapt the latency control window to the link ([#1334](https://github.com/sshuttle/sshuttle/issues/1334)) ([ef22550](https://github.com/sshuttle/sshuttle/commit/ef225500d60dd1b423ec95101753bde857181612))
* allow prompt restart of fixed-port TCP listeners ([#1289](https://github.com/sshuttle/sshuttle/issues/1289)) ([c03f847](https://github.com/sshuttle/sshuttle/commit/c03f847032417bfb54c072bf1af5dd1bea5a8adb))
* avoid dual-stack listener conflicts and track explicit ports ([#1261](https://github.com/sshuttle/sshuttle/issues/1261)) ([3db9616](https://github.com/sshuttle/sshuttle/commit/3db9616f3226217fcefe13510f0230e303ad9538))
* do not recv() idle tunneled connections on every round ([#1336](https://github.com/sshuttle/sshuttle/issues/1336)) ([030f509](https://github.com/sshuttle/sshuttle/commit/030f5096e2d975bd92e755605fad7922f6146d06))
* don't add IPv6 auto nets when there is no IPv6 listener ([#1325](https://github.com/sshuttle/sshuttle/issues/1325)) ([a1bb2a2](https://github.com/sshuttle/sshuttle/commit/a1bb2a2b055275a0636c2ce22a98e72de74b834e))
* don't auto-exclude the remote's IPv6 address when IPv6 is off ([#1316](https://github.com/sshuttle/sshuttle/issues/1316)) ([59c010c](https://github.com/sshuttle/sshuttle/commit/59c010c4cdcbd53f2c097448e25759114a2a6b1f))
* don't crash hostwatch on a non-UTF-8 /etc/hosts ([#1358](https://github.com/sshuttle/sshuttle/issues/1358)) ([1c59ba8](https://github.com/sshuttle/sshuttle/commit/1c59ba8c4b0b4d5a64ff040ce0ed773987f164a8))
* don't crash on a resolv.conf that isn't valid UTF-8 ([#1353](https://github.com/sshuttle/sshuttle/issues/1353)) ([4485965](https://github.com/sshuttle/sshuttle/commit/44859659718516979b7b396fb724e2e5802d8d36))
* don't let --auto-nets override excluded subnets ([#1296](https://github.com/sshuttle/sshuttle/issues/1296)) ([0177ed3](https://github.com/sshuttle/sshuttle/commit/0177ed36c24236d5a1e3e04ea7a1efe9b3f3b658)), closes [#1014](https://github.com/sshuttle/sshuttle/issues/1014)
* don't remove a pidfile that isn't a regular file ([#1335](https://github.com/sshuttle/sshuttle/issues/1335)) ([65b1314](https://github.com/sshuttle/sshuttle/commit/65b13143b44644c4526ce9e31f27b301887f9932))
* drop the zone id of a link-local nameserver from nft rules ([#1272](https://github.com/sshuttle/sshuttle/issues/1272)) ([8fa1f3c](https://github.com/sshuttle/sshuttle/commit/8fa1f3c63dbb830bc51b9d5732c35d83fa4b5215))
* exclude the first ProxyJump hop on its own port ([#1356](https://github.com/sshuttle/sshuttle/issues/1356)) ([7ebd9d8](https://github.com/sshuttle/sshuttle/commit/7ebd9d8961d12d142d7dbc26b24f4cb0dda84489))
* exit cleanly when a stale pidfile can't be removed ([#1342](https://github.com/sshuttle/sshuttle/issues/1342)) ([a8229ad](https://github.com/sshuttle/sshuttle/commit/a8229adc519df2409b31a2166ac45f2dd07968ed))
* exit cleanly when the pidfile can't be created ([#1341](https://github.com/sshuttle/sshuttle/issues/1341)) ([827d958](https://github.com/sshuttle/sshuttle/commit/827d9580475b619a17137e3f60fed41133e507be))
* forward IPv6 UDP through a server that isn't Linux ([#1360](https://github.com/sshuttle/sshuttle/issues/1360)) ([b548441](https://github.com/sshuttle/sshuttle/commit/b5484412f078786a6140a21a3539f8f1535b9d4e))
* **hostwatch:** prevent derived FQDN aliases from overwriting exact or earlier short hostnames ([#1366](https://github.com/sshuttle/sshuttle/issues/1366)) ([354b813](https://github.com/sshuttle/sshuttle/commit/354b8138a386acb29e5a0c21bb2e61cdfb74c1d3))
* ignore blank lines and indented comments in config files ([#1319](https://github.com/sshuttle/sshuttle/issues/1319)) ([8eb78c4](https://github.com/sshuttle/sshuttle/commit/8eb78c40f69d0154e912fbc81556f030eefafedb))
* ignore non-ASCII bytes in netstat output in hostwatch ([#1338](https://github.com/sshuttle/sshuttle/issues/1338)) ([d1be591](https://github.com/sshuttle/sshuttle/commit/d1be5911789dcaa218ac663f6f075ecbf501e5e9))
* ignore non-ASCII host names in hostwatch ([#1339](https://github.com/sshuttle/sshuttle/issues/1339)) ([f232d2f](https://github.com/sshuttle/sshuttle/commit/f232d2f79d06132cf973a761fe9ba5995935efcb))
* keep hostname case when a port is given with -r ([#1348](https://github.com/sshuttle/sshuttle/issues/1348)) ([386adcc](https://github.com/sshuttle/sshuttle/commit/386adccefc4bd0628040f56b47f970b61bc95f8b))
* keep non-UTF-8 bytes in /etc/hosts when adding auto-hosts ([#1357](https://github.com/sshuttle/sshuttle/issues/1357)) ([7fd4c77](https://github.com/sshuttle/sshuttle/commit/7fd4c77ef4ebca14b20f08679f386718ea410673))
* keep running with more than 1024 open file descriptors ([#1315](https://github.com/sshuttle/sshuttle/issues/1315)) ([c8e3572](https://github.com/sshuttle/sshuttle/commit/c8e35725dc717c710019b56d15fa2df204fba294))
* keep the server running when a nameserver is unreachable ([#1318](https://github.com/sshuttle/sshuttle/issues/1318)) ([5aceb6a](https://github.com/sshuttle/sshuttle/commit/5aceb6aa47a6c9df6f0b46fe359218a72dfc3909))
* keep the server running when it runs out of file descriptors ([#1324](https://github.com/sshuttle/sshuttle/issues/1324)) ([a12eaa8](https://github.com/sshuttle/sshuttle/commit/a12eaa854353dcfa03eff1f09781bc0d0dc55b74))
* keep the tunnel up when a DNS or UDP reply cannot be sent ([#1273](https://github.com/sshuttle/sshuttle/issues/1273)) ([a7f52ca](https://github.com/sshuttle/sshuttle/commit/a7f52cadbcabf787ad58f188c12fa2deb825a9bc))
* pf exclusions ignored under a wider include since rules became quick ([#1270](https://github.com/sshuttle/sshuttle/issues/1270)) ([92dd17d](https://github.com/sshuttle/sshuttle/commit/92dd17d4780b0ae68d6742f55b9455eb390afc59))
* **pf:** set up a family that has nameservers but no subnets ([#1321](https://github.com/sshuttle/sshuttle/issues/1321)) ([87b90db](https://github.com/sshuttle/sshuttle/commit/87b90db4373822e7c264f0cb604adf7132475e74))
* reject --tmark values that are not plain hex ([#1314](https://github.com/sshuttle/sshuttle/issues/1314)) ([aba7975](https://github.com/sshuttle/sshuttle/commit/aba797583403a12760f3d8925931d87b1f74d8f2))
* reject an out-of-range --listen port with a clear error ([#1312](https://github.com/sshuttle/sshuttle/issues/1312)) ([cba0390](https://github.com/sshuttle/sshuttle/commit/cba0390fc70b1d5499e7f7f80cf88b73d8ad75f9))
* reject invalid ports in subnet arguments ([#1306](https://github.com/sshuttle/sshuttle/issues/1306)) ([f1f1ef4](https://github.com/sshuttle/sshuttle/commit/f1f1ef48ec1146960de029fb301c5c1c98b583a4))
* reject subnet port ranges that start at 0 ([#1331](https://github.com/sshuttle/sshuttle/issues/1331)) ([7efbbdb](https://github.com/sshuttle/sshuttle/commit/7efbbdbf7f918236363fd0959f45fca8468719e0))
* report a host name with an empty or too long label as unresolvable ([#1364](https://github.com/sshuttle/sshuttle/issues/1364)) ([00987b1](https://github.com/sshuttle/sshuttle/commit/00987b10c42ac8024b38e93022d3afff3c83b31e))
* report an invalid --listen value as a usage error ([#1313](https://github.com/sshuttle/sshuttle/issues/1313)) ([e30cc15](https://github.com/sshuttle/sshuttle/commit/e30cc15c36f52c20c6c741a759bf1db7d2d3e002))
* report an invalid --remote port as a fatal error ([#1320](https://github.com/sshuttle/sshuttle/issues/1320)) ([6e79e91](https://github.com/sshuttle/sshuttle/commit/6e79e916562c61e2e9e075e0f81c2d0f0246abcc))
* rewrite /etc/hosts once per batch of auto-hosts ([#1333](https://github.com/sshuttle/sshuttle/issues/1333)) ([fa309e9](https://github.com/sshuttle/sshuttle/commit/fa309e967365bf7d5deb15e7e77201c5f703e55f))
* route VPN addresses through lo0 on macOS ([#1304](https://github.com/sshuttle/sshuttle/issues/1304)) ([6bcb6dc](https://github.com/sshuttle/sshuttle/commit/6bcb6dca11847a339c74b192547019b70fca2100))
* skip hostwatch when the server has no os.fork ([#1271](https://github.com/sshuttle/sshuttle/issues/1271)) ([2cf4a69](https://github.com/sshuttle/sshuttle/commit/2cf4a6979876d53b2ec973bdde95bb9708e544ba))
* start without IPv6 on a kernel that has none ([#1317](https://github.com/sshuttle/sshuttle/issues/1317)) ([1628ea5](https://github.com/sshuttle/sshuttle/commit/1628ea5a1e58ca6224213c5be5daf072781f9866))
* **tproxy:** match an IPv6 nameserver with /128, not /32 ([#1323](https://github.com/sshuttle/sshuttle/issues/1323)) ([22fb83e](https://github.com/sshuttle/sshuttle/commit/22fb83eeb2623780789903623be22f45dfe3853f))
* treat a pidfile that isn't valid UTF-8 as stale ([#1350](https://github.com/sshuttle/sshuttle/issues/1350)) ([4578b8f](https://github.com/sshuttle/sshuttle/commit/4578b8fc2edb7e09d4037aaffce845b4cb4aae3f))
* treat a pidfile with invalid content as stale ([#1332](https://github.com/sshuttle/sshuttle/issues/1332)) ([00d4e72](https://github.com/sshuttle/sshuttle/commit/00d4e72e2d4950962a5a697e823d7c61738efe6f))
* validate --group the same way as --user ([#1305](https://github.com/sshuttle/sshuttle/issues/1305)) ([37a47b0](https://github.com/sshuttle/sshuttle/commit/37a47b076b909329fe7cdb6d3d56935fad5fb29e))
* validate namespaces in optimized mode ([#1290](https://github.com/sshuttle/sshuttle/issues/1290)) ([f6e9f28](https://github.com/sshuttle/sshuttle/commit/f6e9f28b6da174b4d87ad33210c1b61d273dbb57))


### Performance Improvements

* send up to 32 KiB per mux packet and flush the whole queue ([#1337](https://github.com/sshuttle/sshuttle/issues/1337)) ([49ba4f7](https://github.com/sshuttle/sshuttle/commit/49ba4f7c0ec88a0fc6083fb927bf7f8ab75210aa))


### Documentation

* add missing options to the man page ([#1301](https://github.com/sshuttle/sshuttle/issues/1301)) ([0b1baba](https://github.com/sshuttle/sshuttle/commit/0b1babadb17572f441d7e44231fb112911709786))
* document --no-auto-exclude in the man page ([#1349](https://github.com/sshuttle/sshuttle/issues/1349)) ([208f7b3](https://github.com/sshuttle/sshuttle/commit/208f7b351a6a41d4a13065fe688f106af1584994))
* fix unresolved --sudoers-user reference in usage page ([#1300](https://github.com/sshuttle/sshuttle/issues/1300)) ([3e9a9f6](https://github.com/sshuttle/sshuttle/commit/3e9a9f64d9112503d0dfbf13f3b999bb5a84ee98))
* remove leftover literal block marker in Windows page ([#1299](https://github.com/sshuttle/sshuttle/issues/1299)) ([bfa4be5](https://github.com/sshuttle/sshuttle/commit/bfa4be5543000935d638bb20503793694219c2e7))
* show how to exclude the current LAN on macOS ([#1365](https://github.com/sshuttle/sshuttle/issues/1365)) ([d171aec](https://github.com/sshuttle/sshuttle/commit/d171aec886414b9b0ae7fe9fc4341fe0583e8f4b))

## [2.0.0](https://github.com/sshuttle/sshuttle/compare/v1.3.2...v2.0.0) (2026-09-28)


### ⚠ BREAKING CHANGES

* minimum supported Python is now 3.10

### Features

* auto-exclude remote IP ([#1191](https://github.com/sshuttle/sshuttle/issues/1191)) ([97fe674](https://github.com/sshuttle/sshuttle/commit/97fe6746c8ccee811fcc689110d5dde92b1e2ead))


### Bug Fixes

* add quick to pf rules so later anchors cannot discard route-to ([#1253](https://github.com/sshuttle/sshuttle/issues/1253)) ([57d50b5](https://github.com/sshuttle/sshuttle/commit/57d50b584ea0b8b1998051078f672e6e451bc535)), closes [#1036](https://github.com/sshuttle/sshuttle/issues/1036)
* add retry logic to release-please workflow for transient GitHub API failures ([#1204](https://github.com/sshuttle/sshuttle/issues/1204)) ([d183c34](https://github.com/sshuttle/sshuttle/commit/d183c340c92e7b56c9deb92f4c508abd44164c9c))
* close finished sockets on helper threads ([#1236](https://github.com/sshuttle/sshuttle/issues/1236)) ([36115e5](https://github.com/sshuttle/sshuttle/commit/36115e530a2bb060007bf78e64925c73f5522de1))
* Correct PYTHONPATH for --sudoers-no-modify ([#1084](https://github.com/sshuttle/sshuttle/issues/1084)) ([0284a49](https://github.com/sshuttle/sshuttle/commit/0284a49254d410d01b422c1a7ddc88a72572b263))
* **hostwatch:** sanitize hostnames from untrusted DNS PTR records ([baea31a](https://github.com/sshuttle/sshuttle/commit/baea31a6769baeb52e8837ad6cc582017d74676c))
* route PRINT -4 to_ascii [windows] ([cb9c0f3](https://github.com/sshuttle/sshuttle/commit/cb9c0f3548c0af9cf224e069aca596c2f1308c22))


### Miscellaneous Chores

* drop Python 3.9 support ([9b911c7](https://github.com/sshuttle/sshuttle/commit/9b911c789855b4d683feb0290b55b3c8bd7fa5fa))

## [1.3.2](https://github.com/sshuttle/sshuttle/compare/v1.3.1...v1.3.2) (2025-08-08)


### Bug Fixes

* improve broken pipe (EPIPE) error handling in socket operations ([47c5afe](https://github.com/sshuttle/sshuttle/commit/47c5afe3f5e65d84894b617803e3272a0987f641))
* improve broken pipe (EPIPE) error handling in socket operations ([514847e](https://github.com/sshuttle/sshuttle/commit/514847e7d86f65be7315f390e20987a9352840ca))
* Updates sudoers config according to executable ([934fac9](https://github.com/sshuttle/sshuttle/commit/934fac9d6c0f86223e3e7120148d346d9b20c9d0))

## [1.3.1](https://github.com/sshuttle/sshuttle/compare/v1.3.0...v1.3.1) (2025-03-25)


### Bug Fixes

* add pycodestyle config ([5942376](https://github.com/sshuttle/sshuttle/commit/5942376090395d0a8dfe38fe012a519268199341))
* add python lint tools ([ae3c022](https://github.com/sshuttle/sshuttle/commit/ae3c022d1d67de92f1c4712d06eb8ae76c970624))
* correct bad version number at runtime ([7b66253](https://github.com/sshuttle/sshuttle/commit/7b662536ba92d724ed8f86a32a21282fea66047c))
* Restore "nft" method ([375810a](https://github.com/sshuttle/sshuttle/commit/375810a9a8910a51db22c9fe4c0658c39b16c9e7))

## [1.3.0](https://github.com/sshuttle/sshuttle/compare/v1.2.0...v1.3.0) (2025-02-23)


### Features

* switch to a network namespace on Linux ([8a123d9](https://github.com/sshuttle/sshuttle/commit/8a123d9762b84f168a8ca8c75f73e590954e122d))


### Bug Fixes

* prevent UnicodeDecodeError parsing iptables rule with comments ([cbe3d1e](https://github.com/sshuttle/sshuttle/commit/cbe3d1e402cac9d3fbc818fe0cb8a87be2e94348))
* remove temp build hack ([1f5e6ce](https://github.com/sshuttle/sshuttle/commit/1f5e6cea703db33761fb1c3f999b9624cf3bc7ad))
* support ':' sign in password ([7fa927e](https://github.com/sshuttle/sshuttle/commit/7fa927ef8ceea6b1b2848ca433b8b3e3b63f0509))


### Documentation

* replace nix-env with nix-shell ([340ccc7](https://github.com/sshuttle/sshuttle/commit/340ccc705ebd9499f14f799fcef0b5d2a8055fb4))
* update installation instructions ([a2d405a](https://github.com/sshuttle/sshuttle/commit/a2d405a6a7f9d1a301311a109f8411f2fe8deb37))

## [1.2.0](https://github.com/sshuttle/sshuttle/compare/v1.1.2...v1.2.0) (2025-02-07)


### Features

* Add release-please to build workflow ([d910b64](https://github.com/sshuttle/sshuttle/commit/d910b64be77fd7ef2a5f169b780bfda95e67318d))


### Bug Fixes

* Add support for Python 3.11 and Python 3.11 ([a3396a4](https://github.com/sshuttle/sshuttle/commit/a3396a443df14d3bafc3d25909d9221aa182b8fc))
* bad file descriptor error in windows, fix pytest errors ([d4d0fa9](https://github.com/sshuttle/sshuttle/commit/d4d0fa945d50606360aa7c5f026a0f190b026c68))
* drop Python 3.8 support ([1084c0f](https://github.com/sshuttle/sshuttle/commit/1084c0f2458c1595b00963b3bd54bd667e4cfc9f))
* ensure poetry works for Python 3.9 ([693ee40](https://github.com/sshuttle/sshuttle/commit/693ee40c485c70f353326eb0e8f721f984850f5c))
* fix broken workflow_dispatch CI rule ([4b6f7c6](https://github.com/sshuttle/sshuttle/commit/4b6f7c6a656a752552295863092d3b8af0b42b31))
* Remove more references to legacy Python versions ([339b522](https://github.com/sshuttle/sshuttle/commit/339b5221bc33254329f79f2374f6114be6f30aed))
* replace requirements.txt files with poetry ([85dc319](https://github.com/sshuttle/sshuttle/commit/85dc3199a332f9f9f0e4c6037c883a8f88dc09ca))
* replace requirements.txt files with poetry (2) ([d08f78a](https://github.com/sshuttle/sshuttle/commit/d08f78a2d9777951d7e18f6eaebbcdd279d7683a))
* replace requirements.txt files with poetry (3) ([62da705](https://github.com/sshuttle/sshuttle/commit/62da70510e8a1f93e8b38870fdebdbace965cd8e))
* replace requirements.txt files with poetry (4) ([9bcedf1](https://github.com/sshuttle/sshuttle/commit/9bcedf19049e5b3a8ae26818299cc518ec03a926))
* update nix flake to fix problems ([cda60a5](https://github.com/sshuttle/sshuttle/commit/cda60a52331c7102cff892b9b77c8321e276680a))
* use Python &gt;= 3.10 for docs ([bf29464](https://github.com/sshuttle/sshuttle/commit/bf294643e283cef9fb285d44e307e958686caf46))
