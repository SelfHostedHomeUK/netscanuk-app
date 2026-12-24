// Turns an nmap scan into a list of devices for the Homelab Schematic Prompt Builder.
// Everything here is a best guess from what each device shows on the network.
const dgram = require('dgram');
const fs = require('fs');
const { parseStringPromise } = require('xml2js');

// Ports worth checking for the kind of kit found in a homelab
const PORTS = [
  22, 53, 80, 81, 111, 139, 443, 445, 548, 554, 631, 1883, 2049, 2222, 2283, 2368,
  3000, 3001, 3002, 3003, 3004, 3005, 3010, 3011, 4000, 4533, 5000, 5001, 5055, 5357, 5678, 6767, 6789, 7575, 7878,
  8000, 8001, 8006, 8008, 8009, 8060, 8080, 8081, 8082, 8083, 8084, 8085, 8086, 8088, 8089, 8090, 8096,
  8112, 8123, 8181, 8191, 8265, 8384, 8443, 8686, 8787, 8888, 8989, 9000, 9001, 9090, 9091, 9100, 9117, 9443, 9696, 9925,
  11434, 19999, 32400, 51821, 62078
];

// -sT asks for ordinary connections. The default scan can't see Docker's ports on the machine it runs on.
// -Pn because findHosts has already worked out which devices are there.
function nmapArgs(ips) {
  return [
    '-sT', '-Pn', '-sV', '--version-light',
    '--script=http-title,http-generator,nfs-showmount',
    '-p', PORTS.join(','),
    '-T4', '--max-retries', '2', '--host-timeout', '3m',
    '-oX', '-', ...ips
  ];
}

// Every address in a target that cleanTarget has accepted
function addresses(target) {
  const base = target.split(/[/-]/)[0], last = Number(base.split('.')[3]), prefix = base.replace(/\d+$/, '');
  let from = last, to = last;
  if (target.includes('/')) {
    const size = 2 ** (32 - Number(target.split('/')[1]));
    from = last - (last % size); to = from + size - 1;
    if (size > 2) { from++; to--; } // skip the network and broadcast addresses
  } else if (target.includes('-')) to = Number(target.split('-')[1]);
  return Array.from({ length: to - from + 1 }, (_, i) => prefix + (from + i));
}

// The system's own list of devices it has heard from: { ip: mac }
function neighbours() {
  const seen = {};
  try {
    for (const line of fs.readFileSync('/proc/net/arp', 'utf8').split('\n').slice(1)) {
      const [ip, , flags, mac] = line.split(/\s+/);
      if (mac && (parseInt(flags, 16) & 2) && mac !== '00:00:00:00:00:00') seen[ip] = mac.toUpperCase();
    }
  } catch { /* not Linux */ }
  return seen;
}

// Knock on every address three times over about 12 seconds, and note who answers.
// Phones and tablets doze between WiFi beacons, so a single quick knock misses them.
async function findHosts(target, own) {
  const wanted = addresses(target), found = {};
  const socket = dgram.createSocket('udp4');
  socket.on('error', () => {});
  for (let round = 0; round < 3; round++) {
    for (const ip of wanted) socket.send(Buffer.from([0]), 9, ip, () => {});
    await new Promise(done => setTimeout(done, 4000));
    const seen = { ...neighbours(), ...own };
    for (const ip of wanted) if (seen[ip]) found[ip] = seen[ip];
  }
  socket.close();
  // One address given by hand is worth trying even if it stays quiet
  if (wanted.length === 1 && !(target in found)) found[target] = '';
  return found;
}

// Who made it, from nmap's own list of network address codes
let makers;
function maker(mac) {
  if (!makers) {
    makers = {};
    try {
      for (const line of fs.readFileSync('/usr/share/nmap/nmap-mac-prefixes', 'utf8').split('\n')) {
        const m = /^([0-9A-F]{6}) (.+)$/i.exec(line);
        if (m) makers[m[1].toUpperCase()] = m[2];
      }
    } catch { /* list not installed */ }
  }
  if (mac.startsWith('00:00:00')) return '';
  return makers[mac.replace(/:/g, '').slice(0, 6)] || '';
}

// The builder's own names for services it has tick boxes for
const KNOWN = [
  ['pihole', /pi-?hole/i], ['plex', /\bplex\b/i], ['jellyfin', /jellyfin/i], ['qbittorrent', /qbittorrent|vuetorrent/i],
  ['ghost', /generator: ghost\b/i], ['grafana', /grafana/i], ['immich', /immich/i],
  ['homeassistant', /home ?assistant/i], ['nextcloud', /nextcloud/i]
];
// Anything else goes in the "Other services" box
const OTHER = [
  ['Portainer', /portainer/i], ['Uptime Kuma', /uptime kuma/i], ['Proxmox', /proxmox/i], ['Jackett', /jackett/i],
  ['Sonarr', /sonarr/i], ['Radarr', /radarr/i], ['Tdarr', /tdarr/i], ['Vaultwarden', /vaultwarden/i],
  ['AdGuard Home', /adguard/i], ['TrueNAS', /truenas/i], ['Synology DSM', /synology/i],
  ['Nginx Proxy Manager', /nginx proxy manager/i], ['Prometheus', /prometheus/i], ['InfluxDB', /influxdb/i],
  ['Navidrome', /navidrome/i], ['Prowlarr', /prowlarr/i], ['Bazarr', /bazarr/i], ['Syncthing', /syncthing/i],
  ['FlareSolverr', /flaresolverr/i], ['n8n', /\bn8n\b/i], ['Homarr', /homarr/i], ['Netdata', /netdata/i], ['AxeOS', /axeos/i], ['Transmission', /transmission/i], ['Deluge', /deluge/i],
  ['Mosquitto', /mosquitto|\bmqtt\b/i], ['Samba', /samba smbd/i]
];
// Ports that give the service away on their own
const BY_PORT = { 32400: 'plex', 8123: 'homeassistant', 2283: 'immich', 8096: 'jellyfin' };
const OTHER_BY_PORT = { 9117: 'Jackett', 8191: 'FlareSolverr', 8265: 'Tdarr' };

const PI_MAC = /^(B8:27:EB|DC:A6:32|E4:5F:01|D8:3A:DD|2C:CF:67|28:CD:C1|88:A2:9E)/i;
const VM_MAC = /^(52:54:00|BC:24:11|00:0C:29|00:50:56|08:00:27|00:15:5D)/i;

const LABEL = {
  router: 'Router', extender: 'WiFi extender', server: 'Server', pi: 'Raspberry Pi', nas: 'NAS', vm: 'VM',
  desktop: 'Desktop PC', laptop: 'Laptop', phone: 'Phone', tablet: 'Tablet', tv: 'Smart TV',
  streamer: 'Streaming box', console: 'Games console', printer: 'Printer', other: 'Device'
};

const list = v => (v === undefined || v === null || v === '' ? [] : Array.isArray(v) ? v : [v]);

function guessType(d) {
  const n = d.hostname, v = d.vendor, has = p => d.ports.includes(p);
  if (d.ip === d.gateway) return ['router', 'being the default gateway'];
  if (/ipad|galaxy-?tab|tablet/i.test(n)) return ['tablet', 'its name'];
  if (/iphone|pixel-?\d|android|galaxy|oneplus|redmi/i.test(n)) return ['phone', 'its name'];
  if (/macbook|laptop|thinkpad/i.test(n)) return ['laptop', 'its name'];
  if (/roku|chromecast|fire-?tv|apple-?tv|streambar|sonos/i.test(n + ' ' + v) || has(8060)) return ['streamer', 'its name, maker or Roku port'];
  if (/playstation|xbox|nintendo|\bps[45]\b/i.test(n + ' ' + v) || /sony interactive/i.test(v)) return ['console', 'its name or maker'];
  if (VM_MAC.test(d.mac)) return ['vm', 'its virtual network address'];
  if (PI_MAC.test(d.mac) || /raspberry/i.test(v + ' ' + n) || /raspbian/i.test(d.text)) return ['pi', 'its Raspberry Pi name, maker or system'];
  if (/axeos|bitaxe/i.test(d.text + ' ' + n)) return ['other', 'its Bitaxe web page or name'];
  if (/synology|qnap|asustor|terramaster/i.test(v + ' ' + d.text) || /truenas/i.test(d.text)) return ['nas', 'its maker or web page'];
  if (/printer|laserjet|officejet|envy|brother|epson|canon/i.test(n + ' ' + v) || (has(9100) && has(631))) return ['printer', 'its name, maker or printer port'];
  if (/smart-?tv|bravia|webos|\btv\b/i.test(n)) return ['tv', 'its name'];
  if (/extender|repeater|access-?point|\bre\d{3}\b/i.test(n + ' ' + d.text)) return ['extender', 'its name or web page'];
  if (has(62078)) return ['phone', 'a port that iPhones and iPads use'];
  if (has(22) || d.services.length || d.other.length) return ['server', 'the services it runs'];
  if (has(5357) || (has(139) && has(445))) return ['desktop', 'Windows file sharing'];
  if (d.mac && (parseInt(d.mac.slice(0, 2), 16) & 2)) return ['phone', 'its private network address, as phones and tablets use'];
  return ['other', 'very little, as nothing gave it away'];
}

async function readDevices(xml, { gateway = '', hosts = {} } = {}) {
  const run = (await parseStringPromise(xml, { explicitArray: false })).nmaprun;
  const scanned = {};
  for (const host of list(run?.host)) {
    const ip = list(host.address).map(a => a.$).find(a => a.addrtype === 'ipv4')?.addr;
    if (ip) scanned[ip] = host;
  }
  const devices = [];

  // Go by who answered, so a device that kept every port shut is still listed
  for (const [ip, mac] of Object.entries(hosts)) {
    const host = scanned[ip] || {};
    const said = String(list(host.hostnames?.hostname)[0]?.$?.name || '').split('.')[0].slice(0, 60);
    const hostname = said === '_gateway' ? '' : said;

    const d = {
      ip, gateway, hostname,
      mac, vendor: maker(mac),
      ports: [], services: [], other: [], shares: [], text: '', os: ''
    };

    const scripts = [];
    for (const port of list(host.ports?.port)) {
      if (port.state?.$?.state !== 'open') continue;
      const num = Number(port.$.portid), s = port.service?.$ || {};
      d.ports.push(num);
      const out = list(port.script).map(x => x.$);
      scripts.push(...out);
      // Port names nmap only guessed from the number are left out
      const said = s.method === 'probed' ? [s.name, s.product, s.version, s.extrainfo] : [];
      const text = [...said, ...out.map(o => (o.id === 'http-generator' ? 'generator: ' : '') + o.output)].filter(Boolean).join(' ');
      d.text += ' ' + text;
      const hits = KNOWN.filter(([, re]) => re.test(text)).map(([k]) => k);
      if (!hits.length && BY_PORT[num] && !/\bemby\b/i.test(text)) hits.push(BY_PORT[num]);
      if (OTHER_BY_PORT[num]) d.other.push(OTHER_BY_PORT[num]);
      d.services.push(...hits);
      d.other.push(...OTHER.filter(([, re]) => re.test(text)).map(([k]) => k));
      const os = /raspbian/i.test(text) ? 'Raspberry Pi OS' : /ubuntu/i.test(text) ? 'Ubuntu' : /debian/i.test(text) ? 'Debian' : '';
      if (os && !d.os) d.os = os;
    }
    scripts.push(...list(host.hostscript?.script).map(x => x.$));

    for (const s of scripts.filter(x => x.id === 'nfs-showmount')) {
      for (const line of String(s.output).split('\n')) {
        const m = /^\s*(\/\S*)/.exec(line);
        if (m && !d.shares.includes(m[1])) d.shares.push(m[1]);
      }
    }
    d.services = [...new Set(d.services)];
    d.other = [...new Set(d.other)];
    [d.type, d.why] = guessType(d);
    devices.push(d);
  }

  const num = ip => ip.split('.').reduce((n, p) => n * 256 + Number(p), 0);
  devices.sort((a, b) => num(a.ip) - num(b.ip));

  // Every device needs its own name on the diagram
  const used = {};
  return devices.map(d => {
    let name = d.hostname || (d.ip === d.gateway ? 'Router' : `${LABEL[d.type]} ${d.ip.split('.')[3]}`);
    if (used[name.toLowerCase()]) name += ` (${d.ip.split('.')[3]})`;
    used[name.toLowerCase()] = 1;
    return {
      name, ip: d.ip, type: d.type, why: d.why, vendor: d.vendor, os: d.os,
      services: d.services, other: d.other, shares: d.shares, dns: d.ports.includes(53)
    };
  });
}

module.exports = { nmapArgs, findHosts, readDevices, addresses };
