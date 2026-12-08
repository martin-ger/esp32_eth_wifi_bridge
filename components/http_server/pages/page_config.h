/* Configuration page template - ESP32 Ethernet-WiFi Bridge */
#include "wifi_config.h"

/* Config Page - Chunked for streaming */
#define CONFIG_CHUNK_HEAD "<html>\
<head>\
<meta name='viewport' content='width=device-width, initial-scale=1, maximum-scale=1, user-scalable=0'>\
<meta charset='UTF-8'>\
<title>Configuration</title>\
<link rel='icon' href='favicon.png'>\
</head>\
<style>\
* { box-sizing: border-box; margin: 0; padding: 0; }\
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif; background: linear-gradient(135deg, #1a1510 0%, #1e1a12 100%); color: #e0e0e0; padding: 1rem; min-height: 100vh; line-height: 1.6; }\
h1 { font-size: 1.5rem; font-weight: 600; color: #ffb300; margin-bottom: 1rem; text-shadow: 0 0 20px rgba(255, 179, 0, 0.3); }\
h2 { font-size: 1.15rem; font-weight: 500; color: #ffb300; margin: 1.5rem 0 0.75rem 0; padding-bottom: 0.5rem; border-bottom: 1px solid rgba(255, 179, 0, 0.2); }\
#container { max-width: 500px; margin: 0 auto; padding: 1.5rem; background: rgba(36, 30, 20, 0.9); border-radius: 16px; box-shadow: 0 8px 32px rgba(0, 0, 0, 0.4); backdrop-filter: blur(10px); }\
form { margin-bottom: 1.5rem; }\
table { width: 100%; border-collapse: collapse; }\
td { padding: 0.5rem 0; vertical-align: top; }\
td:first-child { color: #888; font-size: 0.9rem; padding-right: 0.75rem; width: 35%; text-align: right; }\
input[type='text'], input[type='password'], input[type='number'] { width: 100%; background: rgba(40, 30, 15, 0.6); border: 1px solid rgba(255, 179, 0, 0.2); border-radius: 8px; color: #e0e0e0; padding: 0.75rem; font-size: 0.95rem; }\
input[type='text']:focus, input[type='password']:focus, input[type='number']:focus, select:focus { outline: none; border-color: #ffb300; box-shadow: 0 0 0 3px rgba(255, 179, 0, 0.1); background: rgba(40, 30, 15, 0.8); }\
input::placeholder { color: #666; }\
select { width: 100%; background: rgba(40, 30, 15, 0.6); border: 1px solid rgba(255, 179, 0, 0.2); border-radius: 8px; color: #e0e0e0; padding: 0.75rem; font-size: 0.95rem; cursor: pointer; -webkit-appearance: none; -moz-appearance: none; appearance: none; background-image: url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='8'%3E%3Cpath d='M1 1l5 5 5-5' stroke='%23ffb300' stroke-width='1.5' fill='none'/%3E%3C/svg%3E\"); background-repeat: no-repeat; background-position: right 0.75rem center; padding-right: 2rem; }\
select option { background: #1e1a12; color: #e0e0e0; }\
input[type='checkbox'], input[type='radio'] { -webkit-appearance: none; -moz-appearance: none; appearance: none; width: 18px; height: 18px; border: 2px solid rgba(255, 179, 0, 0.3); border-radius: 4px; background: rgba(40, 30, 15, 0.6); cursor: pointer; vertical-align: middle; position: relative; flex-shrink: 0; }\
input[type='radio'] { border-radius: 50%; }\
input[type='checkbox']:checked, input[type='radio']:checked { background: #ffb300; border-color: #ffb300; }\
input[type='checkbox']:checked::after { content: ''; position: absolute; left: 4px; top: 1px; width: 6px; height: 10px; border: solid #1a1510; border-width: 0 2px 2px 0; transform: rotate(45deg); }\
input[type='radio']:checked::after { content: ''; position: absolute; left: 3px; top: 3px; width: 8px; height: 8px; border-radius: 50%; background: #1a1510; }\
input[type='checkbox']:focus, input[type='radio']:focus { outline: none; border-color: #ffb300; box-shadow: 0 0 0 3px rgba(255, 179, 0, 0.1); }\
.ok-button, .red-button { border: none; border-radius: 8px; padding: 0.75rem 1.5rem; font-size: 0.95rem; font-weight: 600; cursor: pointer; width: 100%; margin-top: 0.5rem; }\
.ok-button { background: linear-gradient(135deg, #f7971e 0%, #ffd200 100%); color: #1a1510; box-shadow: 0 4px 15px rgba(247, 151, 30, 0.4); }\
.red-button { background: linear-gradient(135deg, #e65100 0%, #bf360c 100%); color: #fff; box-shadow: 0 4px 15px rgba(230, 81, 0, 0.4); }\
small { display: block; color: #888; font-size: 0.85rem; margin-top: 0.5rem; line-height: 1.4; }\
@media (max-width: 600px) { body { padding: 0.5rem; } #container { padding: 1rem; } h1 { font-size: 1.25rem; } h2 { font-size: 1rem; } td:first-child { font-size: 0.8rem; width: 40%; } input[type='text'], input[type='password'], input[type='number'], select { font-size: 0.9rem; padding: 0.65rem; } select { padding-right: 1.75rem; } .ok-button, .red-button { font-size: 0.9rem; padding: 0.65rem 1.25rem; } }\
</style>\
<body>\
<div id='container'>\
<div style='display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.5rem;'>\
<div style='display: flex; align-items: center;'>\
<a href='/' style='display: inline-block; margin-right: 1rem;'><img src='/favicon.png' alt='Home' style='width: 64px; height: 64px; border: none;'></a>\
<h1 style='margin: 0;'>Configuration</h1>\
</div>"

/* After logout section */
#define CONFIG_CHUNK_SCRIPT "\
</div>\
<script>\
var qs = window.location.search.substr(1);\
var formSubmitted = qs.indexOf('ap_ssid=') !== -1 || qs.indexOf('staticip=') !== -1 || qs.indexOf('reset=') !== -1 || qs.indexOf('disable_interface=') !== -1 || qs.indexOf('hostname=') !== -1 || qs.indexOf('pcap_save=') !== -1 || qs.indexOf('dhcps_save=') !== -1;\
if (formSubmitted) {\
document.getElementById('container').style.display = 'none';\
document.body.innerHTML ='<div id=\"container\"><h1>Configuration</h1><p style=\"text-align:center; margin: 2rem 0; color: #ffb300;\">Settings saved! Rebooting...</p></div>';\
setTimeout(\"location.href = '/'\", 10000);\
}\
</script>"

/* AP Settings section - uses: ap_ssid, ap_channel, auth_sel0/1/2, ap_en_checked, open_checked, hidden_checked */
#define CONFIG_CHUNK_AP "\
<h2>Access Point Settings</h2>\
<form action='' method='GET'>\
<table>\
<tr><td>SSID</td><td><input type='text' name='ap_ssid' value='%s' placeholder='Network name'/></td></tr>\
<tr><td>Password</td><td><input type='text' id='ap_pw' name='ap_password' placeholder='unchanged' oninput=\"document.getElementById('ap_op').checked=false;\"/></td></tr>\
<tr><td>Channel</td><td><input type='number' name='ap_channel' min='0' max='%d' value='%d' style='width:4em'/> <span style='color:#888;font-size:0.85rem;'>(0 = auto)</span></td></tr>\
<tr><td>Country</td><td><input type='text' name='wifi_cc' maxlength='2' value='%s' style='width:4em'/> <span style='color:#888;font-size:0.85rem;'>ISO 3166 (e.g. US, DE, 01=world)</span></td></tr>\
<tr><td>Security</td><td><select name='ap_auth'><option value='0' %s>WPA2/WPA3</option><option value='1' %s>WPA2 only</option><option value='2' %s>WPA3 only</option></select></td></tr>\
<tr><td>Enabled</td><td><input type='checkbox' name='ap_enable' value='1' %s></td></tr>\
<tr><td>Options</td><td><input type='checkbox' id='ap_op' name='ap_open' value='1' %s onchange=\"if(this.checked)document.getElementById('ap_pw').value='';\"> <span style='color:#888;font-size:0.85rem;'>Open (no password)</span> &nbsp; <input type='checkbox' name='ap_hidden' value='1' %s> <span style='color:#888;font-size:0.85rem;'>Hidden SSID</span></td></tr>\
<tr><td></td><td><input type='submit' value='Save &amp; Reboot' class='ok-button'/></td></tr>\
</table>\
</form>"

/* WiFi mode section - uses: ap_chk, sta_chk, sta_ssid, pw_placeholder */
#define CONFIG_CHUNK_WIFIMODE "\
<h2>WiFi Mode</h2>\
<form action='' method='GET'>\
<input type='hidden' name='wifi_mode_save' value='1'/>\
<table>\
<tr><td>Mode</td><td>\
<label style='margin-right: 0.8rem;'><input type='radio' name='wifi_mode' value='ap' %s> Access Point</label>\
<label><input type='radio' name='wifi_mode' value='sta' %s> Station (uplink)</label>\
</td></tr>\
<tr><td>Uplink SSID</td><td><input type='text' name='sta_ssid' value='%s' placeholder='Upstream WiFi name'/></td></tr>\
<tr><td>Uplink Password</td><td><input type='text' name='sta_password' placeholder='%s'/><br/>\
<label style='font-size:0.85rem;'><input type='checkbox' name='sta_open' value='1'> Open network (clear the stored password)</label></td></tr>\
<tr><td></td><td><input type='submit' value='Save &amp; Reboot' class='ok-button'/></td></tr>\
</table>\
<small>Station mode joins an existing WiFi and bridges the wired side to it (IPv4/ARP, MAC-NAT). The AP and the built-in DHCP server are unavailable; the upstream DHCP server serves all clients.</small>\
</form>"

/* Management IP section - uses: static_ip, subnet_mask, gateway */
#define CONFIG_CHUNK_MGMT_IP "\
<h2>Management IP</h2>\
<form action='' method='GET'>\
<table>\
<tr><td>Static IP</td><td><input type='text' name='staticip' value='%s' placeholder='192.168.4.1'/></td></tr>\
<tr><td>Subnet Mask</td><td><input type='text' name='subnetmask' value='%s' placeholder='255.255.255.0'/></td></tr>\
<tr><td>Gateway</td><td><input type='text' name='gateway' value='%s' placeholder='(optional)'/></td></tr>\
<tr><td></td><td><input type='submit' value='Save &amp; Reboot' class='ok-button'/></td></tr>\
</table>\
<small>Management IP for accessing this web interface on the bridged network. Leave empty for DHCP.</small>\
</form>"

/* DHCP Server section - uses: dhcps_en_chk, dhcps_dis_chk, dhcps_start, dhcps_end, dhcps_lease, dhcps_dns */
#define CONFIG_CHUNK_DHCPS "\
<h2>DHCP Server</h2>\
<form action='' method='GET'>\
<input type='hidden' name='dhcps_save' value='1'/>\
<table>\
<tr><td>Service</td><td>\
<label style='margin-right: 0.8rem;'><input type='radio' name='dhcps_enabled' value='1' %s> Enabled</label>\
<label><input type='radio' name='dhcps_enabled' value='0' %s> Disabled</label>\
</td></tr>\
<tr><td>Pool Start</td><td><input type='text' name='dhcps_start' value='%s' placeholder='192.168.4.10'/></td></tr>\
<tr><td>Pool End</td><td><input type='text' name='dhcps_end' value='%s' placeholder='192.168.4.110'/></td></tr>\
<tr><td>Lease (min)</td><td><input type='number' name='dhcps_lease' value='%lu' min='1' max='14400' style='width:6em'/></td></tr>\
<tr><td>DNS</td><td><input type='text' name='dhcps_dns' value='%s' placeholder='(use bridge IP)'/></td></tr>\
<tr><td></td><td><input type='submit' value='Save &amp; Reboot' class='ok-button'/></td></tr>\
</table>\
<small>Requires static management IP. Disable your upstream DHCP server to avoid conflicts.</small>\
</form>"

/* Hostname section - uses: hostname */
#define CONFIG_CHUNK_HOSTNAME "\
<h2>Hostname</h2>\
<form action='' method='GET'>\
<table>\
<tr><td>Hostname</td><td><input type='text' name='hostname' value='%s' placeholder='%s'/></td></tr>\
<tr><td></td><td><input type='submit' value='Save &amp; Reboot' class='ok-button'/></td></tr>\
</table>\
</form>"

/* PCAP Capture section - uses: pcap_off_chk, pcap_on_chk, pcap_snaplen, bridge_ip */
#define CONFIG_CHUNK_PCAP "\
<h2>Packet Capture (PCAP)</h2>\
<form action='' method='GET'>\
<input type='hidden' name='pcap_save' value='1'/>\
<table>\
<tr><td>Capture</td><td>\
<label style='margin-right: 0.8rem;'><input type='radio' name='pcap_enabled' value='1' %s> Enabled</label>\
<label><input type='radio' name='pcap_enabled' value='0' %s> Disabled</label>\
</td></tr>\
<tr><td>Snaplen</td><td><input type='number' name='pcap_snaplen' value='%d' min='64' max='1600' style='width: 100px;'/> bytes</td></tr>\
<tr><td></td><td><input type='submit' value='Save' class='ok-button'/></td></tr>\
</table>\
<small style='font-family:monospace;'>use with: nc %s 19000 | wireshark -k -i -</small>\
</form>"

/* Remote Console section (SSH) - uses: rc_en_chk, rc_dis_chk, rc_color, rc_status, rc_kick, rc_port, rc_ap_chk, rc_eth_chk, rc_timeout, rc_fp */
#define CONFIG_CHUNK_RC "\
<h2>Remote Console</h2>\
<form action='' method='GET'>\
<input type='hidden' name='rc_save' value='1'/>\
<table>\
<tr><td>Service</td><td>\
<label style='margin-right: 1rem;'><input type='radio' name='rc_enabled' value='1' %s> Enabled</label>\
<label><input type='radio' name='rc_enabled' value='0' %s> Disabled</label>\
</td></tr>\
<tr><td>Status</td><td><strong style='color: %s;'>%s</strong>%s</td></tr>\
<tr><td>Port</td><td><input type='number' name='rc_port' value='%d' min='1' max='65535' style='width: 100px;'/></td></tr>\
<tr><td>Bind</td><td>\
<label style='margin-right: 0.8rem;'><input type='checkbox' name='rc_bind_ap' value='1' %s> WiFi</label>\
<label><input type='checkbox' name='rc_bind_eth' value='1' %s> ETH</label>\
</td></tr>\
<tr><td>Idle Timeout</td><td><input type='number' name='rc_timeout' value='%lu' min='0' max='86400' style='width: 100px;'/> sec (0 = no)</td></tr>\
<tr><td>SSH Host Key</td><td><code style='font-size: 0.8rem; word-break: break-all;'>%s</code></td></tr>\
<tr><td></td><td><input type='submit' value='Save' class='ok-button'/></td></tr>\
</table>\
</form>"

/* Device management and footer */
#define CONFIG_CHUNK_TAIL "\
<h2>Device Management</h2>\
<div id='mainContent'>\
<h3 style='font-size:1rem;color:#aaa;margin:1rem 0 0.5rem;'>Firmware Update (OTA)</h3>"

/* OTA info (running partition, version) is streamed dynamically here */
#define CONFIG_CHUNK_TAIL2 "\
<table>\
<tr><td>Upload</td><td>\
<label style='display:inline-block;padding:0.6rem 1rem;background:rgba(22,33,62,0.6);border:1px solid rgba(0,217,255,0.2);border-radius:8px;color:#e0e0e0;font-size:0.9rem;cursor:pointer;transition:all 0.3s;margin-bottom:0.5rem;'>\
<input type='file' id='otaFile' accept='.bin' style='display:none;'/>\
<span id='otaFileName'>Choose .bin file...</span>\
</label><br/>\
<button type='button' onclick='uploadOTA()' class='ok-button'>Upload Firmware</button>\
<div id='otaProgress' style='margin-top:0.5rem;'>\
<div id='otaBar' style='display:none;height:6px;background:rgba(255,179,0,0.2);border-radius:3px;overflow:hidden;'>\
<div id='otaBarFill' style='height:100%;width:0;background:#ffb300;transition:width 0.3s;'></div>\
</div>\
</div>\
<div id='otaStatus' style='margin-top:0.5rem;font-size:0.9rem;'></div>\
</td></tr>\
</table>\
<h3 style='font-size:1rem;color:#aaa;margin:1.5rem 0 0.5rem;'>Reboot</h3>\
<form action='' method='GET'>\
<table>\
<tr><td>Device</td><td><input type='submit' name='reset' value='Reboot Now' class='red-button'/></td></tr>\
</table>\
</form>\
</div>\
<div id='rebootScreen' style='display:none;text-align:center;padding:2rem 0;'>\
<h2 style='color:#4caf50;margin-bottom:1rem;' id='rebootTitle'>Success</h2>\
<p style='font-size:1.1rem;margin-bottom:0.5rem;' id='rebootMsg'>The device is rebooting...</p>\
<p style='font-size:1.5rem;font-weight:bold;color:#ffb300;' id='countdown'></p>\
<p style='color:#888;font-size:0.9rem;' id='rebootHint'>Redirecting to home page...</p>\
</div>\
<script>\
document.getElementById('otaFile').addEventListener('change',function(){document.getElementById('otaFileName').textContent=this.files[0]?this.files[0].name:'Choose .bin file...';});\
function uploadOTA(){\
var f=document.getElementById('otaFile').files[0];\
if(!f){document.getElementById('otaStatus').textContent='Select a firmware file first.';return;}\
if(!f.name.endsWith('.bin')){document.getElementById('otaStatus').innerHTML='<span style=\"color:#ff5252;\">Please select a .bin file</span>';return;}\
document.getElementById('otaStatus').textContent='Uploading...';\
document.getElementById('otaBar').style.display='block';\
var xhr=new XMLHttpRequest();\
xhr.open('POST','/api/ota-upload',true);\
xhr.upload.onprogress=function(e){if(e.lengthComputable){var pct=Math.round(e.loaded/e.total*100);document.getElementById('otaBarFill').style.width=pct+'%';document.getElementById('otaStatus').textContent='Uploading... '+pct+'%';}};\
xhr.onload=function(){\
try{var d=JSON.parse(xhr.responseText);\
if(d.ok){\
document.getElementById('mainContent').style.display='none';\
document.getElementById('rebootScreen').style.display='block';\
document.getElementById('rebootTitle').textContent='Firmware Updated';\
document.getElementById('rebootMsg').textContent='The device is rebooting with new firmware.';\
var c=10;var el=document.getElementById('countdown');\
var t=setInterval(function(){c--;el.textContent=c;if(c<=0){clearInterval(t);window.location.href='/';}},1000);\
}else{\
document.getElementById('otaBarFill').style.width='0';document.getElementById('otaBar').style.display='none';\
document.getElementById('otaStatus').innerHTML='<span style=\"color:#ff5252;\">'+d.msg+'</span>';\
}}catch(e){document.getElementById('otaStatus').innerHTML='<span style=\"color:#ff5252;\">Upload failed</span>';}\
};\
xhr.onerror=function(){document.getElementById('otaStatus').innerHTML='<span style=\"color:#ff5252;\">Connection error</span>';};\
xhr.send(f);\
}\
function factoryReset(){\
if(!confirm('Factory reset will erase ALL settings and reboot:\\n\\n- WiFi AP returns to the default SSID/password\\n- Management IP reverts to DHCP (the device will likely get a new address)\\n- The web password is removed\\n\\nContinue?'))return;\
var st=document.getElementById('frStatus');st.textContent='Resetting...';\
var xhr=new XMLHttpRequest();\
xhr.open('POST','/api/factory-reset',true);\
xhr.onload=function(){\
try{var d=JSON.parse(xhr.responseText);\
if(d.ok){\
document.getElementById('mainContent').style.display='none';\
document.getElementById('dangerZone').style.display='none';\
document.getElementById('rebootScreen').style.display='block';\
document.getElementById('rebootTitle').textContent='Factory Reset Done';\
document.getElementById('rebootMsg').textContent='All settings were erased and the device is rebooting.';\
document.getElementById('rebootHint').textContent='Reconnect to the default WiFi AP, or find the device\\'s new DHCP address on your network.';\
}else{st.innerHTML='<span style=\"color:#ff5252;\">'+d.msg+'</span>';}\
}catch(e){st.innerHTML='<span style=\"color:#ff5252;\">Factory reset failed (HTTP '+xhr.status+')</span>';}\
};\
xhr.onerror=function(){st.innerHTML='<span style=\"color:#ff5252;\">Connection error</span>';};\
xhr.send();\
}\
</script>\
<div id='dangerZone' style='margin-top: 2rem; padding: 1rem; background: #fff3cd; border: 2px solid #ff9800; border-radius: 8px;'>\
<h2 style='color: #ff6b00; margin-bottom: 0.5rem;'>Danger Zone</h2>\
<p style='margin-bottom: 1rem; color: #666; font-size: 0.9rem;'>This will disable the web interface completely. You can only re-enable it via the console using the 'web_ui enable' command.</p>\
<form action='' method='GET'>\
<table>\
<tr><td style='color: #d32f2f; font-weight: bold;'>Disable Interface</td>\
<td><input type='submit' name='disable_interface' value='Disable' class='red-button' onclick='return confirm(\"Are you sure? The web interface will be disabled and can only be re-enabled via the console.\");'/></td></tr>\
</table>\
</form>\
<p style='margin: 1rem 0; color: #666; font-size: 0.9rem;'>Factory reset erases all settings (AP, management IP, password, services) and reboots with defaults.</p>\
<table>\
<tr><td style='color: #d32f2f; font-weight: bold;'>Factory Reset</td>\
<td><button type='button' onclick='factoryReset()' class='red-button'>Factory Reset</button>\
<div id='frStatus' style='margin-top:0.5rem;font-size:0.9rem;'></div></td></tr>\
</table>\
</div>\
<div style='margin-top: 2rem; text-align: center;'>\
<a href='/' style='padding: 0.75rem 2rem; background: linear-gradient(135deg, #f7971e 0%, #ffd200 100%); color: #1a1510; border: none; border-radius: 8px; text-decoration: none; font-size: 0.95rem; font-weight: 600;'>Home</a>\
</div>\
</div>\
</body>\
</html>"

