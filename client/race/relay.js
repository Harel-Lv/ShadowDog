// Each pair exchanges only the latest frame. A fresh challenge prevents an old
// session in the same room from moving a runner or starting a rematch.
const endpoint = 'https://shadowdog-global-scores.nearbyknot5.chatgpt.site/relay';
const encoder = new TextEncoder();
const digest = value => crypto.subtle.digest('SHA-256', encoder.encode(value));

export class RaceRelay {
  constructor(room, host, peer, isHost) {
    this.side = isHost ? 0 : 1;
    this.identity = JSON.stringify(['shadowdog-v1', room, host, peer]);
    this.challenge = crypto.randomUUID();
    this.serial = 0;
    this.lastSerial = 0;
    this.next = 0;
    this.pendingInput = {};
    this.lastReceived = -Infinity;
  }

  async exchange(frame, accept) {
    this.busy = true;
    try {
      if (!this.key) {
        this.key = await crypto.subtle.importKey('raw', await digest('key'+this.identity), 'AES-GCM', false, ['encrypt','decrypt']);
        this.channel = Array.from(new Uint8Array(await digest('channel'+this.identity)), b => b.toString(16).padStart(2,'0')).join('');
      }
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const message = { challenge:this.challenge, echo:this.remote, serial:++this.serial, frame };
      const encrypted = await crypto.subtle.encrypt({name:'AES-GCM', iv}, this.key, encoder.encode(JSON.stringify(message)));
      const payload = btoa(String.fromCharCode(...iv, ...new Uint8Array(encrypted)));
      const response = await fetch(endpoint, {
        method:'POST', body:JSON.stringify({channel:this.channel, side:this.side, frame:payload}),
        signal:AbortSignal.timeout(this.lastReceived === -Infinity ? 12000 : 3000),
      });
      if (!response.ok) throw new Error('Relay unavailable');
      const data = await response.json();
      if (!data.frame) return;
      const bytes = Uint8Array.from(atob(data.frame), c=>c.charCodeAt(0));
      const plain = await crypto.subtle.decrypt({name:'AES-GCM', iv:bytes.slice(0,12)}, this.key, bytes.slice(12));
      const incoming = JSON.parse(new TextDecoder().decode(plain));
      if (incoming.challenge === this.challenge) return;
      if (this.remote !== incoming.challenge) {
        this.remote = incoming.challenge;
        this.lastSerial = 0;
      }
      if (incoming.echo !== this.challenge || incoming.serial <= this.lastSerial) return;
      this.lastSerial = incoming.serial;
      this.lastReceived = performance.now();
      accept(incoming.frame);
    } catch {
      this.next = performance.now() + 750;
    } finally {
      this.busy = false;
    }
  }
}
