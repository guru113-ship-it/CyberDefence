// Fictional flow summaries only. Keep the intended category out of the API request.
const profiles = [
  // Name, port, connections, packet bytes, duration in ms, entropy in hundredths
  ['Port scan', 80, [40,180], [48,96], [300,2000], [15,40]],
  ['Brute force', 22, [160,480], [160,320], [25,90], [70,86]],
  ['Lateral movement', 445, [55,140], [320,980], [400,2400], [75,89]],
  ['Data exfiltration', 443, [90,210], [1200,1480], [500,3200], [92,99]],
  ['Ransomware', 443, [60,180], [450,1000], [600,2900], [93,99]],
  ['SQL injection', 3306, [70,180], [220,670], [200,1500], [75,89]],
  ['Cross-site scripting', 80, [70,180], [350,820], [150,2100], [70,88]],
  ['Normal baseline', 443, [1,4], [400,780], [1800,5200], [10,30]],
];

export const scenarioNames = profiles.map(([name]) => name);
export const batchSizes = [1, 5, 8, 20];
const sample = ([min,max]) => min + Math.floor(Math.random() * (max - min + 1));

export function makeBatch(choice, count, uuid = () => crypto.randomUUID()) {
  if (!batchSizes.includes(count)) throw new Error('Invalid batch size');
  const pool = profiles.filter(([name]) => choice === 'Mixed' || name === choice);
  if (!pool.length) throw new Error('Unknown scenario');
  let remaining = [];
  return Array.from({length: count}, () => {
    if (!remaining.length) remaining = pool.slice();
    const [profile] = remaining.splice(sample([0, remaining.length - 1]), 1);
    const [name, port, connections, bytes, ms, entropy] = profile;
    return {name, flow: {
      sensor_event_id: uuid(), attack_type: 'unknown', severity: 'low', protocol: 'TCP',
      src_ip: '192.0.2.' + sample([20,29]), dst_ip: '198.51.100.' + (20 + profiles.indexOf(profile)),
      src_port: sample([49152,65535]), dst_port: port, connection_count: sample(connections),
      packet_size: sample(bytes), duration: sample(ms)/1000, payload_entropy: sample(entropy)/100,
    }};
  });
}
