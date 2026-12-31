@moduledoc """
kodou (鼓動) — the dual-pulse wire: a Flash channel paced by ibuki's token bucket and a Tide channel paced by ibuki's LEDBAT controller from the one-way delay each acknowledgement measures, over one UDP socket the host frames (0x02 Flash, 0x01 Tide); and the gossip of crash proofs on it: an alert on Flash, the artifact on Tide when a peer asks for it, verified by its content hash and kept in kensa's `kensa-immunity.v1` file.

The host words are `flash_*` (the comm_flash capability) and `tide_*` (comm_scavenger); the clock paces both, so under a stepped clock a run repeats. The host refuses a frame past 1280 bytes, and holds each wire's Flash channel to the same rate and burst as ibuki's bucket (`flash_bytes_per_second`, 16 KiB/s), refusing a send past it as a catchable `:rate_limited`; so a program that calls `flash_put` itself is paced too. `virtualize(:comm_flash, {using: :loopback})` and the same for comm_scavenger carry the frames in process, with no socket.

    parts("abcdef", 4) #=> ["abcd", "ef"]
"""

use("ibuki", %i[flash flash_send tide tide_ack tide_loss])
use("jisho", %i[delete has?])
use("kazu", [:sum])
use("kyohi", [:raised])
use("moji", %i[after_first before_first checked drop_chars take_chars])
use("retsu", %i[first is_empty last push size])

@doc """
schema: the immunity file's schema, as kensa reads it.

    schema #=> "kensa-immunity.v1"
"""
def schema()
  "kensa-immunity.v1"
end

@doc """
kensa_capabilities: the host capabilities a `kensa-immunity.v1` entry can name; a crash that breached any other is refused, so one entry never makes the whole file unreadable.

    member?("comm-flash", kensa_capabilities) #=> true
    member?("gpu", kensa_capabilities) #=> false
"""
def kensa_capabilities()
  %w[
    process
    filesystem
    environment
    clock
    network
    entropy
    comm-flash
    comm-scavenger
    mpc-threshold
    storage-append
    audio-out
    audio-in
    display
  ]
end

@doc """
part_room: the bytes of artifact text one Tide part carries, under the 1271 a Tide frame holds less the part's header.

    part_room #=> 1180
"""
def part_room()
  1180
end

@doc """
link: one end of the wire bound to `addr`, with the channels `channels:` names (`%i[flash tide]`), a Flash bucket from `flash:` and a Tide controller from `tide:` (ibuki's defaults), and the Tide ring's bounds from `ring:`. `payloads: :bytes` makes it a wire for bytes: what comes is a list of bytes and may be anything; without it the host drops a frame that is no text. One acknowledgement may speak for `together:` frames of a road that came together (4), at most the 24 it can name. `clock:` gives the time in ms for all that Tide does (the host's clock); a test that gives its own repeats on any machine.

    link("127.0.0.1:0", {channels: [:tide]}).flight #=> 0
"""
def link(addr, opts)
  checked(opts, %i[channels clock flash payloads ring tide together])
  together = opts[:together] or 4
  if not integer?(together) or together < 1 or together > 24
    raise(
      :bad_option,
      "one acknowledgement speaks for 1 to 24 frames, got #{to_s(together)}"
    )
  end
  channels = opts[:channels] or %i[flash tide]
  if is_empty(channels) or
      not every?((c) -> member?(c, %i[flash tide]), channels)
    raise(
      :bad_option,
      "a link's channels are :flash and :tide, got #{to_s(channels)}"
    )
  end
  w = if member?(:flash, channels)
    flash_open(addr)
  end
  wire = if member?(:tide, channels)
    tide_open(
      w or addr,
      if opts[:payloads].nil?
        opts[:ring] or {}
      else
        {**opts[:ring] or {}, payloads: opts.payloads}
      end
    )
  else
    w
  end
  {
    wire:,
    channels:,
    clock: opts[:clock] or (() -> now_ms),
    flash: flash(opts[:flash] or {}),
    tide: tide(opts[:tide] or {}),
    flight: 0,
    moved: 0,
    evicted: 0,
    sent: nil,
    seen: {},
    together:,
    unsaid: 0,
    held: nil
  }
end

@doc """
quiet_ms: how long a window waits for an acknowledgement before what is on the way counts as lost.

    quiet_ms #=> 2000
"""
def quiet_ms()
  2000
end

@doc """
address: the host:port a link's socket is bound to, which a peer sends to.

    starts_with?(address(link("127.0.0.1:0", {})), "127.0.0.1:") #=> true
"""
def address(l)
  if member?(:tide, l.channels)
    tide_stats(l.wire).address
  else
    flash_stats(l.wire).address
  end
end

# waive B0083: integration debt recorded 2026-11-13: no test of this file declared kind: :integration reaches it yet
@doc """
emit: the link after one Flash frame to `peer`, sent when the bucket holds its bytes (the payload and its framing byte) and after waiting out the bucket when it does not; `sent:` names when and how many bytes. A frame past the MTU is a :bad_option raise and sends nothing. Under a real clock the host reads its clock a moment after the bucket did, so at the margin it can refuse what the bucket passed: emit waits the host's `wait_ms` once and sends again, and a second refusal raises.

    emit(link("127.0.0.1:0", {}), "127.0.0.1:9", "hi").sent.bytes #=> 3
"""
def emit(l, peer, payload)
  bytes = length(text_bytes(payload)) + 1
  at = now_ms
  r = flash_send(l.flash, bytes, at)
  if r.verdict == :refused
    raise(:bad_option, r.why)
  elsif r.verdict == :wait
    sleep_ms(r.wait_ms)
    emit({**l, flash: r.bucket}, peer, payload)
  else
    begin
      flash_put(l.wire, peer, payload)
    rescue :rate_limited as e
      if e.data.wait_ms.nil?
        raise(e)
      end
      sleep_ms(e.data.wait_ms)
      flash_put(l.wire, peer, payload)
    end
    {**l, flash: r.bucket, sent: {at_ms: at, bytes:}}
  end
end

@doc """
queue: the link with one Tide data frame for `peer` in the host's ring, counting the oldest frames the ring evicted to hold it.

    queue(link("127.0.0.1:0", {}), "127.0.0.1:9", "bulk").evicted #=> 0
"""
def queue(l, peer, body)
  {**l, evicted: l.evicted + tide_put(l.wire, peer, "d#{body}")}
end

@doc """
pump: the link after the ring released what the Tide window allows: the controller's window less the bytes in flight, each frame stamped with the clock. When nothing was acknowledged for `quiet_ms`, what is in flight counts as lost: a lost frame is never acknowledged, so its bytes would fill the window for ever.

    pump(link("127.0.0.1:0", {})).flight #=> 0
"""
def pump(l)
  now = (l.clock)()
  open = if l.flight > 0 and now - l.moved > quiet_ms
    {**l, flight: 0, tide: tide_loss(l.tide)}
  else
    l
  end
  room = blue::max(0, open.tide.cwnd - open.flight)
  released = tide_release(open.wire, room, now)
  {
    **open,
    flight: open.flight + released,
    moved: if open.flight == 0
      now
    else
      open.moved
    end
  }
end

@doc """
acked: the link after an acknowledgement of `bytes` that measured `delay_ms` of one-way delay: the controller moves its window, and the bytes leave flight.

    acked(link("127.0.0.1:0", {}), 0, 1280).flight #=> 0
"""
def acked(l, delay_ms, bytes)
  now = (l.clock)()
  {
    **l,
    tide: tide_ack(l.tide, {delay_ms:, bytes:, now_ms: now, flight: l.flight}),
    flight: blue::max(0, l.flight - bytes),
    moved: now
  }
end

@doc """
road: what is on the way to one peer: the frames nobody acknowledged yet, oldest first, the bytes of them, how many were ever sent, the round trip as it is felt and when the peer was last heard. A new road has none.

    road.flight #=> 0
"""
def road()
  {count: 0, out: [], flight: 0, rtt_ms: nil, heard: 0}
end

@doc """
send_on: the road after one frame was sent on it at once. The frame carries its number and its acknowledgement names it. `body` is a text or a list of bytes. `tag` is what the sender calls it, and comes back when the frame is lost.

    send_on(link("127.0.0.1:0", {}), "127.0.0.1:9", road, "bulk", :first, 0).count #=> 1
"""
def send_on(l, peer, r, body, tag, now)
  head = "n#{r.count}:"
  bytes = tide_send(
    l.wire,
    peer,
    if string?(body)
      "#{head}#{body}"
    else
      append(text_bytes(head), body)
    end,
    now
  )
  {
    **r,
    count: r.count + 1,
    flight: r.flight + bytes,
    out: push(r.out, {n: r.count, at: now, bytes:, tag:})
  }
end

def without(r, gone, out, now)
  {
    road: {
      **r,
      out:,
      flight: r.flight - sum(map((e) -> e.bytes, gone)),
      heard: now
    },
    lost: gone
  }
end

@doc """
seen_after: which numbers came on a road, after one more: the highest is `top`, and bit k of `before` says that `top - 1 - k` came too, for the last 24.

    seen_after({top: 4, before: 1}, 6) #=> {top: 6, before: 6}
"""
def seen_after(seen, n)
  if seen.nil?
    {top: n, before: 0}
  elsif n > seen.top
    step = n - seen.top
    {
      top: n,
      before: if step > 24
        0
      else
        (seen.before * expt(2, step) + expt(2, step - 1)) % 16_777_216
      end
    }
  elsif n == seen.top or came?(seen, n) or seen.top - n > 24
    seen
  else
    {**seen, before: seen.before + expt(2, seen.top - 1 - n)}
  end
end

@doc """
came?: whether a number is among those that came.

    map((n) -> came?({top: 6, before: 6}, n), [6, 5, 4, 3]) #=> [true, false, true, true]
"""
def came?(seen, n)
  back = seen.top - n
  back == 0 or
    back > 0 and back <= 24 and floor(seen.before / expt(2, back - 1)) % 2 == 1
end

@doc """
upto: how many frames of a road's `out` have a number up to `top`, looked for from `i` on. They stand in the order they were sent, so the first newer one ends it.

    upto([{n: 1}, {n: 3}, {n: 4}], 3, 0) #=> 2
"""
def upto(out, top, i)
  if i >= size(out) or out[i].n > top
    i
  else
    upto(out, top, i + 1)
  end
end

@doc """
settled: the `road` after an acknowledgement, the `bytes` it shows to have arrived, and the frames it shows to be `lost`: those that did not come and were sent three or more before the highest that did, which is how far frames may overtake each other (RFC 9002). An acknowledgement names all numbers that came lately, so one that is lost costs nothing.

    settled(road, {n: 4}, 9) #=> {road: {**road, heard: 9}, lost: [], bytes: 0}
"""
def settled(r, ack, now)
  seen = ack[:seen] or {top: ack.n, before: 0}
  top = seen.top
  near = blue::take(upto(r.out, top, 0), r.out)
  came = filter((e) -> e.n == ack.n or came?(seen, e.n), near)
  others = filter((e) -> e.n != ack.n and not came?(seen, e.n), near)
  lost = filter((e) -> e.n + 3 <= top, others)
  felt = retsu::find_first((e) -> e.n == ack.n, came)
  after = without(
    r,
    append(came, lost),
    append(drop(size(lost), others), drop(size(near), r.out)),
    now
  )
  {
    road: {
      **after.road,
      rtt_ms: if felt.nil?
        r.rtt_ms
      elsif r.rtt_ms.nil?
        now - felt.at
      else
        (7 * r.rtt_ms + now - felt.at) / 8
      end
    },
    lost:,
    bytes: sum(map((e) -> e.bytes, came))
  }
end

@doc """
overdue: the `road` when nothing was heard for `wait_ms` and frames are on the way, and the frames that are `lost` by that: the last frames of a burst have none after them that could show it.

    overdue(road, 9000, 200).lost #=> []
"""
def overdue(r, now, wait_ms)
  if is_empty(r.out) or now - blue::max(r.heard, first(r.out).at) <= wait_ms
    {road: r, lost: []}
  else
    lost = filter((e) -> now - e.at > wait_ms, r.out)
    without(r, lost, drop(size(lost), r.out), now)
  end
end

@doc """
unmarked: what a frame carries after its one-letter mark `d`. A link moves hundreds of full frames a second, so the letter is cut in one native pass; only a body that begins with the mark itself is cut letter by letter.

    unmarked("dhello") #=> "hello"
"""
def unmarked(payload)
  if starts_with?(payload, "dd")
    drop_chars(payload, 1)
  else
    trim(payload, {side: :start, chars: "d"})
  end
end

@doc """
marked?: whether a payload, a text or its bytes, begins with a letter.

    [marked?("dx", "d"), marked?([100, 0], "d"), marked?([], "d")] #=> [true, true, false]
"""
def marked?(payload, mark)
  if string?(payload)
    starts_with?(payload, mark)
  else
    not is_empty(payload) and payload[0] == text_bytes(mark)[0]
  end
end

@doc """
framed: the number of a data frame, nil when it was not sent on a road, and the body it carries: a text when the payload is one, else bytes.

    framed("n12:a:b") #=> {n: 12, body: "a:b"}
    framed([110, 49, 58, 0, 255]) #=> {n: 1, body: [0, 255]}
"""
def framed(payload)
  whole = marked?(payload, "d")
  if string?(payload)
    if whole
      {n: nil, body: unmarked(payload)}
    else
      {
        n: to_int(drop_chars(before_first(payload, ":"), 1)),
        body: after_first(payload, ":")
      }
    end
  elsif whole
    {n: nil, body: drop(1, payload)}
  else
    at = blue::max(1, position(58, blue::take(24, payload)))
    {
      n: to_int(bytes_text(drop(1, blue::take(at, payload))) or ""),
      body: drop(at + 1, payload)
    }
  end
end

@doc """
take: the next Tide frame within `timeout_ms`: a data frame is acknowledged at once with the delay it measured, and with its number when it came on a `road`, and its body delivered; when more frames of the same road wait already, the last of them answers for all, up to the link's `together:`; an acknowledgement moves the window, when its frame came on no road, and `ack:` says the delay and the bytes in it, so that one who talks to many peers can keep a window for each of them; `idle:` when none came. Keep the `link:` it gives, also when you refuse the frame: it may hold the next frame already, and an older link gives that one again.

    take(link("127.0.0.1:0", {}), 0).idle #=> true
"""
def take(l, timeout_ms)
  f = l.held or tide_next(l.wire, timeout_ms)
  if f.nil?
    {link: l, from: nil, body: nil, ack: nil, idle: true}
  elsif marked?(f.payload, "d") or marked?(f.payload, "n")
    t = (l.clock)()
    came = framed(f.payload)
    seen = if not came.n.nil?
      seen_after(get(l.seen, f.from), came.n)
    end
    after = if not came.n.nil? and l.unsaid + 1 < l.together
      tide_next(l.wire, 0)
    end
    more = not after.nil? and
      after.from == f.from and
      marked?(after.payload, "n")
    if not more
      tide_send(
        l.wire,
        f.from,
        ack_text(t - f.sent_ms, f.bytes, came.n, seen),
        t
      )
    end
    {
      link: {
        **l,
        held: after,
        unsaid: if more
          l.unsaid + 1
        else
          0
        end,
        seen: if seen.nil?
          l.seen
        else
          assoc(l.seen, f.from, seen)
        end
      },
      from: f.from,
      body: came.body,
      ack: nil,
      idle: false
    }
  else
    ack = ack_of(f.payload)
    moved = if ack.nil? or not ack.n.nil?
      l
    else
      acked(l, ack.delay_ms, ack.bytes)
    end
    {link: {**moved, held: nil}, from: f.from, body: nil, ack:, idle: false}
  end
end

@doc """
ack_text: the payload of an acknowledgement: the delay and the bytes of one frame, and for a frame of a road its number and the numbers that came lately.

    ack_text(4, 9, nil, nil) #=> "a{\"bytes\":9,\"delay_ms\":4}"
"""
def ack_text(delay_ms, bytes, n, seen)
  "a#{json_stringify(
  if n.nil?
    {delay_ms:, bytes:}
  else
    {delay_ms:, bytes:, n:, top: seen.top, before: seen.before}
  end
)}"
end

@doc """
ack_of: the delay and bytes an acknowledgement's payload names, and for a frame of a road its number and those that came lately, or nil for anything that is not an acknowledgement.

    ack_of("a{\"bytes\":9,\"delay_ms\":4}") #=> {delay_ms: 4, bytes: 9, n: nil, seen: nil}
"""
def ack_of(payload)
  text = if string?(payload)
    payload
  else
    bytes_text(payload)
  end
  doc = if not text.nil? and starts_with?(text, "a")
    json_read(drop_chars(text, 1)) rescue nil
  end
  if map?(doc) and integer?(doc["delay_ms"]) and integer?(doc["bytes"])
    {
      delay_ms: doc["delay_ms"],
      bytes: doc["bytes"],
      n: doc["n"],
      seen: if every?(integer?, map((k) -> get(doc, k), %w[n top before]))
        {top: doc["top"], before: doc["before"]}
      end
    }
  end
end

@doc """
parts: a text cut into pieces of at most `room` UTF-8 bytes, never inside a character.

    parts("ab", 1) #=> ["a", "b"]
"""
def parts(text, room)
  cut = reduce(
    fn(acc, c)
      b = length(text_bytes(c))
      if acc.bytes + b > room and acc.cur != ""
        {done: push(acc.done, acc.cur), cur: c, bytes: b}
      else
        {**acc, cur: "#{acc.cur}#{c}", bytes: acc.bytes + b}
      end
    end,
    {done: [], cur: "", bytes: 0},
    chars(text)
  )
  if cut.cur == ""
    cut.done
  else
    push(cut.done, cut.cur)
  end
end

@doc """
part_body: the Tide body of the `index`th of `count` parts of the artifact named `hash`.

    part_body("b3:#{blake3_hex("")}", 0, 1, "x") == "Pb3:#{blake3_hex("")}:0:1:x" #=> true
"""
def part_body(hash, index, count, part)
  "P#{hash}:#{to_s(index)}:#{to_s(count)}:#{part}"
end

@doc """
read_body: a gossip body read back: `{kind: :want, hash:}`, `{kind: :part, hash:, index:, count:, part:}`, or nil for anything else.

    read_body("Wb3:#{blake3_hex("")}").kind #=> :want
"""
def read_body(body)
  rest = drop_chars(body, 1)
  hash = take_chars(rest, 67)
  if not hash_ok?(hash)
    nil
  elsif starts_with?(body, "W") and length(rest) == 67
    {kind: :want, hash:}
  elsif starts_with?(body, "P") and starts_with?(drop_chars(rest, 67), ":")
    tail = drop_chars(rest, 68)
    index = to_int(before_first(tail, ":"))
    after = after_first(tail, ":")
    count = to_int(before_first(after, ":"))
    if index.nil? or count.nil? or index < 0 or index >= count
      nil
    else
      {kind: :part, hash:, index:, count:, part: after_first(after, ":")}
    end
  end
end

@doc """
hash_ok?: whether a text is a BLAKE3 hash as kensa writes one: `b3:` and 64 lowercase hex digits.

    hash_ok?("b3:#{blake3_hex("x")}") #=> true
"""
def hash_ok?(h)
  string?(h) and
    length(h) == 67 and
    starts_with?(h, "b3:") and
    every?(
      (c) -> member?(c, chars("0123456789abcdef")),
      chars(drop_chars(h, 3))
    )
end

@doc """
crash_hash: a crash's content address: `b3:` and the BLAKE3 hash of its canonical JSON, the digest tameshi and kensa compute.

    crash_hash("{}") == "b3:#{blake3_hex("{}")}" #=> true
"""
def crash_hash(canon)
  "b3:#{blake3_hex(canon)}"
end

@doc """
violation_of: what a crash breached: its `violation` block when it has one (blue-trace version 3), else the capability breach its tape ends on (`class`, `capability`, `host`), or nil.

    violation_of({"tape" => []}) #=> nil
"""
def violation_of(doc)
  v = doc["violation"]
  if map?(v)
    {class: v["class"], capability: v["capability"], host: v["host"]}
  else
    breaches = filter(
      fn(e)
        f = if map?(e)
          e["fatal"]
        end
        map?(f) and f["kind"] == "capability-breach"
      end,
      doc["tape"] or []
    )
    if is_empty(breaches)
      nil
    else
      e = last(breaches)
      message = e["fatal"]["message"] or ""
      {
        class: "LatticeCeilingBreach",
        capability: before_first(
          after_first(message, "reaches the host ("),
          ")"
        ),
        host: e["call"]
      }
    end
  end
end

@doc """
alert_of: the Flash alert a crash's canonical JSON makes: its crash hash, the crashed definition's def_hash, its violation class and its size.

    alert_of("{\"def_hash\":\"d\",\"tape\":[]}").class #=> nil
"""
def alert_of(canon)
  doc = json_read(canon)
  v = violation_of(doc)
  {
    crash_hash: crash_hash(canon),
    def_hash: doc["def_hash"],
    class: if v.nil?
      nil
    else
      v.class
    end,
    bytes: length(text_bytes(canon))
  }
end

@doc """
entry_of: the `kensa-immunity.v1` entry a crash's canonical JSON makes, or a :refused raise naming why: a crash that breached no lattice ceiling, a capability the file cannot name, or a def_hash that is not one.

    raised(() -> entry_of("{\"tape\":[]}")) #=> :refused
"""
def entry_of(canon)
  doc = json_read(canon)
  h = crash_hash(canon)
  v = violation_of(doc)
  d = doc["def_hash"]
  if v.nil? or v.class != "LatticeCeilingBreach"
    raise(
      :refused,
      "crash #{h} names no LatticeCeilingBreach, the one violation kensa immunizes"
    )
  end
  if not member?(v.capability, kensa_capabilities)
    raise(
      :refused,
      "crash #{h} breached #{to_s(v.capability)}, which kensa-immunity.v1 cannot name; it names #{join(kensa_capabilities, ", ")}"
    )
  end
  if not hash_ok?(d)
    raise(
      :refused,
      "crash #{h} has def_hash #{to_s(d)}, not b3: and 64 hex digits"
    )
  end
  e = {
    "capability" => v.capability,
    "class" => v.class,
    "crash_hash" => h,
    "def_hash" => d
  }
  named = if string?(doc["definition"])
    assoc(e, "definition", doc["definition"])
  else
    e
  end
  if string?(v.host)
    assoc(named, "host", v.host)
  else
    named
  end
end

@doc """
be32: a count as four big-endian bytes.

    be32(258) #=> [0, 0, 1, 2]
"""
def be32(n)
  [
    floor(n / 16_777_216) % 256,
    floor(n / 65536) % 256,
    floor(n / 256) % 256,
    n % 256
  ]
end

@doc """
length_prefixed: texts as one byte list, each its UTF-8 length in four big-endian bytes then its bytes, so no two lists of texts encode alike (tameshi's `length_prefixed`).

    length_prefixed(["ab"]) #=> [0, 0, 0, 2, 97, 98]
"""
def length_prefixed(fields)
  reduce(
    fn(acc, f)
      b = text_bytes(f)
      append(acc, be32(length(b)), b)
    end,
    [],
    fields
  )
end

@doc """
immunity_digest: the digest a `kensa-immunity.v1` file carries over its entries: BLAKE3 over the schema and the canonical entries, length-prefixed.

    hash_ok?(immunity_digest([])) #=> true
"""
def immunity_digest(entries)
  "b3:#{blake3_hex(length_prefixed([schema, json_stringify(entries)]))}"
end

@doc """
immunity_text: the canonical text of a `kensa-immunity.v1` file holding `entries`.

    starts_with?(immunity_text([]), "{\"digest\":\"b3:") #=> true
"""
def immunity_text(entries)
  json_stringify(
    {
      "digest" => immunity_digest(entries),
      "entries" => entries,
      "schema" => schema
    }
  )
end

@doc """
immunity_entries: the entries of a `kensa-immunity.v1` file's text, empty for nil, or a :refused raise when its schema, its order or its digest does not read.

    immunity_entries(immunity_text([])) #=> []
"""
def immunity_entries(text)
  if text.nil?
    []
  else
    doc = json_read(text)
    entries = doc["entries"] or []
    hashes = map((e) -> e["crash_hash"], entries)
    if doc["schema"] != schema
      raise(
        :refused,
        "immunity: schema #{to_s(doc["schema"])} is not #{schema}"
      )
    end
    if not every?(
      (i) -> compare(hashes[i], hashes[i + 1]) < 0,
      range(blue::max(0, size(hashes) - 1))
    )
      raise(
        :refused,
        "immunity: entries are not sorted by crash hash, each once"
      )
    end
    if immunity_digest(entries) != doc["digest"]
      raise(
        :refused,
        "immunity: its digest does not match its entries; it changed after it was written"
      )
    end
    entries
  end
end

@doc """
immunity_add: entries with one more, sorted by crash hash; the same entries when one already holds its crash hash.

    immunity_add([{"crash_hash" => "b"}], {"crash_hash" => "a"}) #=> [{"crash_hash" => "a"}, {"crash_hash" => "b"}]
"""
def immunity_add(entries, entry)
  h = entry["crash_hash"]
  if every?((e) -> e["crash_hash"] != h, entries)
    sort_keyed((e) -> e["crash_hash"], push(entries, entry))
  else
    entries
  end
end

@doc """
immunize: the entry a crash's canonical JSON makes, appended to the `kensa-immunity.v1` file at `path` (created when absent) after the file's own digest is checked.

    raised(() -> immunize("/nonexistent/kodou/immunity.json", "{\"tape\":[]}")) #=> :refused
"""
def immunize(path, canon)
  e = entry_of(canon)
  held = if path_exists(path)
    read_file(path)
  end
  write_file(path, immunity_text(immunity_add(immunity_entries(held), e)))
  e
end

@doc """
node: a gossip node on a link, keeping its immunity file at `immunity`: the crashes it holds to serve, the alerts it wants the artifact of, the parts it has of each, and the crash hashes its file already holds.

    node(link("127.0.0.1:0", {}), "/nonexistent/immunity.json").known #=> []
"""
def node(l, immunity)
  held = if path_exists(immunity)
    immunity_entries(read_file(immunity))
  else
    []
  end
  {
    link: l,
    immunity:,
    held: {},
    wanted: {},
    got: {},
    known: map((e) -> e["crash_hash"], held),
    refused: [],
    idle: true
  }
end

@doc """
publish: the node after alerting `peer` on Flash to a crash it read (`text`, any `.bluecrash`), holding the crash's canonical JSON to serve when the peer asks.

    size(map_entries(publish(node(link("127.0.0.1:0", {}), "/nonexistent/i.json"), "127.0.0.1:9", "{\"tape\":[]}").held)) #=> 1
"""
def publish(n, peer, text)
  canon = json_canonical(text)
  a = alert_of(canon)
  {
    **n,
    link: emit(n.link, peer, "A#{json_stringify(a)}"),
    held: assoc(n.held, a.crash_hash, canon)
  }
end

# waive B0083: integration debt recorded 2026-11-13: no test of this file declared kind: :integration reaches it yet
@doc """
heed: the node after the next Flash frame within `timeout_ms`: an alert for a crash it neither holds, wants nor is immune to is wanted, and the want goes to its sender on Tide.

    heed(node(link("127.0.0.1:0", {}), "/nonexistent/i.json"), 0).wanted #=> {}
"""
def heed(n, timeout_ms)
  f = flash_next(n.link.wire, timeout_ms)
  a = if f.nil? or not starts_with?(f.payload, "A")
    nil
  else
    json_read(drop_chars(f.payload, 1)) rescue nil
  end
  h = if map?(a)
    a["crash_hash"]
  end
  if not hash_ok?(h) or
      has?(n.held, h) or
      has?(n.wanted, h) or
      member?(h, n.known)
    n
  else
    {
      **n,
      link: pump(queue(n.link, f.from, "W#{h}")),
      wanted: assoc(n.wanted, h, a)
    }
  end
end

@doc """
tend: the node after the next Tide frame within `timeout_ms`: a want for a crash it holds queues every part to the asker; a part of a wanted crash is kept, and the last part verifies the whole against its hash and the alert and immunizes it; `idle:` when no frame came.

    tend(node(link("127.0.0.1:0", {}), "/nonexistent/i.json"), 0).idle #=> true
"""
def tend(n, timeout_ms)
  t = take(n.link, timeout_ms)
  moved = {**n, link: t.link, idle: t.idle}
  m = if t.body.nil?
    nil
  else
    read_body(t.body)
  end
  if m.nil?
    moved
  elsif m.kind == :want
    served(moved, t.from, m.hash)
  elsif has?(moved.wanted, m.hash)
    gathered(moved, m)
  else
    moved
  end
end

@doc """
served: the node after queueing every part of the crash `hash` it holds for `peer` and pumping the window; the same node when it holds no such crash.

    served(node(link("127.0.0.1:0", {}), "/nonexistent/i.json"), "127.0.0.1:9", "b3:x").link.flight #=> 0
"""
def served(n, peer, hash)
  canon = get(n.held, hash)
  if canon.nil?
    n
  else
    ps = parts(canon, part_room)
    queued = reduce(
      (l, i) -> queue(l, peer, part_body(hash, i, size(ps), ps[i])),
      n.link,
      range(size(ps))
    )
    {**n, link: pump(queued)}
  end
end

@doc """
gathered: the node after keeping one part of a wanted crash; with every part in hand the artifact is checked (its hash, its canonical form, the alert's def_hash and class) and immunized, or refused with why.

    gathered(node(link("127.0.0.1:0", {}), "/nonexistent/i.json"), {hash: "h", index: 0, count: 2, part: "x"}).got #=> {"h" => {"0" => "x"}}
"""
def gathered(n, m)
  have = assoc(get(n.got, m.hash) or {}, to_s(m.index), m.part)
  if size(map_entries(have)) < m.count
    {**n, got: assoc(n.got, m.hash, have)}
  else
    text = join(map((i) -> get(have, to_s(i)) or "", range(m.count)), "")
    a = get(n.wanted, m.hash)
    why = refusal_of(text, m.hash, a)
    rest = {**n, got: delete(n.got, m.hash), wanted: delete(n.wanted, m.hash)}
    if why.nil?
      immunize(n.immunity, text)
      {**rest, known: push(n.known, m.hash)}
    else
      {**rest, refused: push(n.refused, why)}
    end
  end
end

@doc """
refusal_of: why an artifact gathered for the alert `a` is refused, or nil: its hash, its canonical form, the alert's def_hash and class, and the entry it makes must all hold.

    starts_with?(refusal_of("{}", "b3:x", {}), "the artifact hashes to") #=> true
"""
def refusal_of(text, hash, a)
  got = crash_hash(text)
  canon = json_canonical(text) rescue nil
  if got != hash
    "the artifact hashes to #{got}, not #{hash}"
  elsif canon != text
    "the artifact is not canonical JSON, so its hash is not the crash hash kensa computes"
  else
    alert = alert_of(text)
    unmade = begin
      entry_of(text)
      nil
    rescue e
      e.message
    end
    if a["def_hash"] != alert.def_hash or a["class"] != alert.class
      "the alert for #{hash} names a def_hash or class its artifact does not"
    elsif not unmade.nil?
      "crash #{hash} makes no kensa-immunity.v1 entry: #{unmade}"
    end
  end
end

@doc """
step: the node after one round: up to `rounds` Flash frames heeded and up to `rounds` Tide frames tended, each waiting at most `timeout_ms`, then the window pumped.

    step(node(link("127.0.0.1:0", {}), "/nonexistent/i.json"), 0, 2).refused #=> []
"""
def step(n, timeout_ms, rounds)
  heeded = reduce((acc, _i) -> heed(acc, 0), n, range(rounds))
  tended = reduce(
    fn(acc, i)
      if i > 0 and acc.idle
        acc
      else
        tend(acc, timeout_ms)
      end
    end,
    heeded,
    range(rounds)
  )
  {**tended, link: pump(tended.link)}
end

test "a part body reads back, and a body that is no gossip reads as nil"
  h = crash_hash("{}")
  m = read_body(part_body(h, 2, 3, "x:y"))
  assert m == {kind: :part, hash: h, index: 2, count: 3, part: "x:y"}
  assert read_body("W#{h}") == {kind: :want, hash: h}
  assert read_body("W#{h}x").nil?
  assert read_body(part_body(h, 3, 3, "x")).nil?
  assert read_body(part_body("b3:nothex", 0, 1, "x")).nil?
  assert read_body("P#{h}x0:1:y").nil?
  assert read_body("").nil?
  assert read_body("Z#{h}").nil?
end

test "parts never cut a character and never pass their room"
  s = "aé€😀b"
  ps = parts(s, 4)
  assert join(ps, "") == s
  assert every?((p) -> length(text_bytes(p)) <= 4, ps)
  assert ps == %w[aé € 😀 b]
  assert parts("", 4) == []
  long = join(map((i) -> to_s(i % 10), range(5000)), "")
  assert join(parts(long, part_room), "") == long
  assert size(parts(long, part_room)) == 5
end

test "a v2 crash's breach is read off its tape, a v3 crash's from its violation block"
  v2 = {
    "tape" => [
      {"call" => "receive", "value" => nil},
      {
        "call" => "is_file?",
        "fatal" => {
          "kind" => "capability-breach",
          "message" => "`is_file?` reaches the host (filesystem), which this process's frame does not grant"
        }
      }
    ]
  }
  assert violation_of(v2) ==
    {class: "LatticeCeilingBreach", capability: "filesystem", host: "is_file?"}
  v3 = {
    "violation" => {
      "class" => "LatticeCeilingBreach",
      "capability" => "network",
      "host" => "http_request"
    }
  }
  assert violation_of(v3).capability == "network"
  assert violation_of({"tape" => [{"call" => "now_ms", "raised" => "x"}]}).nil?
  assert violation_of({}).nil?
end

@doc """
fixture_crash: the canonical JSON of a blue-trace version 3 crash of `%root/reader` that breached `capability` through `read_file`, for the tests beside this file.

    hash_ok?(crash_hash(fixture_crash("filesystem", "d"))) #=> true
"""
def fixture_crash(capability, def_hash)
  json_canonical(
    json_stringify(
      {
        "format" => "blue-trace",
        "version" => 3,
        "definition" => "%root/reader",
        "def_hash" => def_hash,
        "exit" => {"kind" => "fatal"},
        "frame" => nil,
        "violation" => {
          "class" => "LatticeCeilingBreach",
          "capability" => capability,
          "host" => "read_file"
        }
      }
    )
  )
end

test "an entry is kensa's shape, keys and all, and a crash it cannot name is refused alone"
  d = crash_hash("def")
  c = fixture_crash("filesystem", d)
  e = entry_of(c)
  assert map(first, map_entries(e)) ==
    %w[capability class crash_hash def_hash definition host]
  assert e["crash_hash"] == crash_hash(c)
  assert e["host"] == "read_file"
  assert entry_of(fixture_crash("comm-flash", d))["capability"] == "comm-flash"
  assert entry_of(fixture_crash("comm-scavenger", d))["capability"] ==
    "comm-scavenger"
  assert entry_of(fixture_crash("mpc-threshold", d))["capability"] ==
    "mpc-threshold"
  assert entry_of(fixture_crash("storage-append", d))["capability"] ==
    "storage-append"
  assert entry_of(fixture_crash("audio-out", d))["capability"] == "audio-out"
  assert entry_of(fixture_crash("audio-in", d))["capability"] == "audio-in"
  assert entry_of(fixture_crash("display", d))["capability"] == "display"
  assert raised(() -> entry_of(fixture_crash("gpu", d))) == :refused
  assert raised(() -> entry_of(fixture_crash("filesystem", "b3:short"))) ==
    :refused
  assert raised(() -> entry_of(json_canonical("{\"tape\":[]}"))) == :refused
  bare = json_canonical(
    "{\"def_hash\":\"#{d}\",\"violation\":{\"class\":\"LatticeCeilingBreach\",\"capability\":\"clock\"}}"
  )
  assert map(first, map_entries(entry_of(bare))) ==
    %w[capability class crash_hash def_hash]
end

test "the immunity digest is tameshi's length-prefixed BLAKE3 over the schema and the canonical entries"
  assert be32(0) == [0, 0, 0, 0]
  assert be32(16_777_216 * 3 + 65536 * 2 + 256 + 7) == [3, 2, 1, 7]
  assert length_prefixed([]) == []
  assert length_prefixed(["", "é"]) == [0, 0, 0, 0, 0, 0, 0, 2, 195, 169]
  bytes = append(
    [0, 0, 0, 17],
    text_bytes("kensa-immunity.v1"),
    [0, 0, 0, 2],
    text_bytes("[]")
  )
  assert immunity_digest([]) == "b3:#{blake3_hex(bytes)}"
  assert immunity_text([]) ==
    "{\"digest\":\"#{immunity_digest([])}\",\"entries\":[],\"schema\":\"kensa-immunity.v1\"}"
end

test "an immunity file grows by entries in crash-hash order, once each, and an edited file is refused"
  d = crash_hash("def")
  a = entry_of(fixture_crash("filesystem", d))
  b = entry_of(fixture_crash("network", d))
  both = immunity_add(immunity_add([], a), b)
  assert immunity_add(both, a) == both
  assert map((e) -> e["crash_hash"], both) ==
    sort_keyed((h) -> h, [a["crash_hash"], b["crash_hash"]])
  text = immunity_text(both)
  assert json_stringify(immunity_entries(text)) == json_stringify(both)
  assert immunity_entries(nil) == []
  edited = replace(text, "\"network\"", "\"clock\"")
  assert raised(() -> immunity_entries(edited)) == :refused
  assert raised(
    () -> immunity_entries(replace(text, "kensa-immunity.v1", "v0"))
  ) == :refused
  dir = temp_dir("kodou-immunity")
  path = path_join(dir, "kodou-immunity.json")
  immunize(path, fixture_crash("filesystem", d))
  immunize(path, fixture_crash("filesystem", d))
  immunize(path, fixture_crash("network", d))
  assert immunity_entries(read_file(path)) == immunity_entries(text)
  rm(path)
end

test "an acknowledgement reads back only when it names its delay and bytes"
  assert ack_of("a{\"bytes\":9,\"delay_ms\":4}") ==
    {delay_ms: 4, bytes: 9, n: nil, seen: nil}
  seen = {top: 7, before: 3}
  assert ack_of(ack_text(4, 9, 2, seen)) == {delay_ms: 4, bytes: 9, n: 2, seen:}
  assert ack_of("a{\"bytes\":9}").nil?
  assert ack_of("a{").nil?
  assert ack_of("d{\"bytes\":9,\"delay_ms\":4}").nil?
end

test "a Flash frame crosses loopback paced by the bucket, and a frame past the MTU sends nothing"
  a = link("127.0.0.1:0", {channels: [:flash]})
  b = link("127.0.0.1:0", {})
  sent = emit(a, address(b), "alert")
  assert sent.sent.bytes == 6
  got = flash_next(b.wire, 2000)
  assert got.payload == "alert"
  assert got.from == address(a)
  big = join(map((_i) -> "x", range(1280)), "")
  assert raised(() -> emit(a, address(b), big)) == :bad_option
  assert flash_stats(a.wire).sent == 1
  assert raised(() -> link("127.0.0.1:0", {channels: []})) == :bad_option
  assert raised(() -> link("127.0.0.1:0", {channels: [:radio]})) == :bad_option
end

test "a frame the host's rate refuses is sent again once the host's wait has passed"
  a = link("127.0.0.1:0", {channels: [:flash], flash: {rate: 1_000_000}})
  b = link("127.0.0.1:0", {})
  big = join(map((_i) -> "x", range(1279)), "")
  done = reduce((l, _i) -> emit(l, address(b), big), a, range(14))
  assert flash_stats(done.wire).sent == 14
  assert flash_stats(done.wire).refused >= 1
end

test "a body comes back as it was sent, also when it begins with the mark of its frame"
  assert map(unmarked, %w[dhello ddata dddd d]) == ["hello", "data", "ddd", ""]
end

test "a Tide frame is acknowledged with the delay it measured, and the acknowledgement grows the window"
  a = link("127.0.0.1:0", {})
  b = link("127.0.0.1:0", {})
  sent = pump(queue(a, address(b), "bulk"))
  assert sent.flight == 14
  t = take(b, 2000)
  assert t.body == "bulk"
  assert t.from == address(a)
  assert t.ack.nil?
  back = take(sent, 2000)
  assert back.ack.bytes == 14
  assert back.ack.delay_ms == last(back.link.tide.current)
  assert back.body.nil? and not back.idle
  assert back.link.flight == 0
  assert size(back.link.tide.current) == 1
  assert size(sent.tide.current) == 0
  assert take(b, 0).idle
end

test "the Tide window holds what is past it in the ring until acknowledgements free it"
  a = link("127.0.0.1:0", {})
  queued = reduce(
    (l, _i) -> queue(l, "127.0.0.1:9", join(map((_k) -> "x", range(1000)), "")),
    a,
    range(5)
  )
  once = pump(queued)
  assert once.flight == 2020
  assert pump(once).flight == 2020
  assert tide_stats(once.wire).queued == 3
  freed = pump(acked(once, 0, 1010))
  assert freed.tide.cwnd == 3065
  assert freed.flight == 3030
  assert tide_stats(freed.wire).queued == 1
end

test "a window whose frames were all lost opens again, and half as wide"
  l = queue(link("127.0.0.1:0", {}), "127.0.0.1:9", "bulk")
  stuck = {**l, flight: 12800, tide: {**l.tide, cwnd: 12800}}
  assert pump({**stuck, moved: now_ms}).flight == 12800
  again = pump({**stuck, moved: now_ms - 2001})
  assert again.flight == 14
  assert again.tide.cwnd == 6400
end

def roads(n, at)
  {
    **road,
    count: n,
    flight: 100 * n,
    out: map((k) -> {n: k, at: at(k), bytes: 100, tag: "t#{k}"}, range(n))
  }
end

test "an acknowledgement shows which frames are lost, and their bytes leave the road with its own"
  r = roads(6, (k) -> k)
  tags = (s) -> map((e) -> e.tag, s.lost)
  one = settled(r, {n: 0}, 40)
  assert [tags(one), one.road.flight, one.road.rtt_ms] == [[], 500, 40]
  near = settled(one.road, {n: 3}, 43)
  assert [tags(near), near.road.flight] == [[], 400]
  far = settled(near.road, {n: 5}, 61)
  assert [tags(far), far.road.flight, far.road.rtt_ms] == [%w[t1 t2], 100, 42]
  assert map((e) -> e.n, far.road.out) == [4]
  twice = settled(far.road, {n: 5}, 70)
  assert twice == {road: {**far.road, heard: 70}, lost: [], bytes: 0}
end

test "the numbers that came lately are kept in any order they come, and forgotten after 24"
  after = (ns) -> reduce(seen_after, nil, ns)
  known = (ns) -> filter((n) -> came?(after(ns), n), range(60))
  assert known([0]) == [0]
  assert known([0, 1, 2, 5]) == [0, 1, 2, 5]
  assert known([5, 2, 0, 2, 1]) == [0, 1, 2, 5]
  assert known(range(40)) == range(15, 40)
  assert known([3, 4, 28]) == [4, 28]
  assert known([3, 40]) == [40]
  assert known([40, 3]) == [40]
end

test "an acknowledgement that was lost costs nothing: the next one names what came before it"
  r = roads(8, (k) -> k)
  s = settled(r, {n: 7, seen: reduce(seen_after, nil, [0, 1, 3, 4, 5, 7])}, 50)
  assert map((e) -> e.n, s.lost) == [2]
  assert map((e) -> e.n, s.road.out) == [6]
  assert [s.bytes, s.road.flight, s.road.rtt_ms] == [600, 100, 43]
end

test "the last frames of a burst are lost when their peer stays silent, and only those that waited long enough"
  r = {**roads(4, (k) -> 100 * k), heard: 50}
  assert overdue(r, 250, 200) == {road: r, lost: []}
  late = overdue(r, 251, 200)
  assert map((e) -> e.n, late.lost) == [0]
  assert [late.road.flight, size(late.road.out)] == [300, 3]
  assert is_empty(overdue(late.road, 451, 200).lost)
  assert size(overdue(late.road, 510, 200).lost) == 3
end

test "a frame on a road arrives whole, its acknowledgement names it, and the road is empty again", {
  kind: :integration,
  allow: %i[clock comm_scavenger]
}
  a = link("127.0.0.1:0", {channels: [:tide]})
  b = link("127.0.0.1:0", {channels: [:tide]})
  one = send_on(a, address(b), road, "x: 1", :one, now_ms)
  two = send_on(a, address(b), one, "", :two, now_ms)
  assert two.flight == size(text_bytes("n0:x: 1n1:")) + 18
  heard = take(b, 2000)
  assert heard.body == "x: 1"
  assert take(heard.link, 2000).body == ""
  told = take(a, 2000)
  assert told.link.tide == a.tide
  done = settled(two, told.ack, now_ms)
  assert [done.road.flight, done.road.out, done.lost, done.bytes] ==
    [0, [], [], two.flight]
end

test "a link with its own clock measures and stamps by it, and never by the host's", {
  kind: :integration,
  allow: %i[clock comm_scavenger]
}
  at = (ms) -> {channels: [:tide], clock: () -> ms}
  a = link("127.0.0.1:0", at(100))
  b = link("127.0.0.1:0", at(140))
  went = pump(queue(a, address(b), "x"))
  assert went.moved == 100
  assert take(b, 2000).body == "x"
  told = take(went, 2000)
  assert told.ack.delay_ms == 40
  assert told.link.moved == 100
end

test "one acknowledgement speaks for the frames that came together, and a frame that is alone gets its own at once", {
  kind: :integration,
  allow: %i[clock comm_scavenger]
}
  heard = fn(l, wait)
    got = take(l, wait)
    if got.idle
      []
    else
      append([got], heard(got.link, 100))
    end
  end
  told = fn(together, n)
    a = link("127.0.0.1:0", {channels: [:tide]})
    b = link("127.0.0.1:0", {channels: [:tide], together:})
    sent = reduce(
      (r, i) -> send_on(a, address(b), r, "#{i}", i, now_ms),
      road,
      range(n)
    )
    bodies = map((g) -> g.body, heard(b, 2000))
    acks = map((g) -> g.ack, heard(a, 2000))
    left = reduce((r, k) -> settled(r, k, now_ms).road, sent, acks)
    [bodies == map(to_s, range(n)), size(acks), left.flight]
  end
  assert told(4, 8) == [true, 2, 0]
  assert told(1, 8) == [true, 8, 0]
  assert told(4, 1) == [true, 1, 0]
  assert raised(() -> link("127.0.0.1:0", {channels: [:tide], together: 25})) ==
    :bad_option
end

test "a wire for bytes carries what is no text, numbered or not, and its acknowledgements read back", {
  kind: :integration,
  allow: %i[clock comm_scavenger]
}
  a = link("127.0.0.1:0", {channels: [:tide], payloads: :bytes})
  b = link("127.0.0.1:0", {channels: [:tide], payloads: :bytes})
  any = append([58, 0, 255, 254], range(256))
  r = send_on(a, address(b), road, any, :any, now_ms)
  assert take(b, 2000).body == any
  assert settled(r, take(a, 2000).ack, now_ms).road.out == []
  pump(queue(a, address(b), "plain"))
  assert take(b, 2000).body == text_bytes("plain")
  assert take(a, 2000).ack.n.nil?
  assert raised(
    () -> link("127.0.0.1:0", {channels: [:tide], payloads: :letters})
  ) != nil
end

test "a gossiped crash arrives, verifies against its hash and lands in the immunity file once"
  dir = temp_dir("kodou-gossip")
  path = path_join(dir, "kodou-gossip.json")
  la = link("127.0.0.1:0", {})
  lb = link("127.0.0.1:0", {})
  c = fixture_crash("filesystem", crash_hash("def"))
  a = publish(node(la, path_join(dir, "kodou-none.json")), address(lb), c)
  b = node(lb, path)
  rounds = reduce(
    fn(acc, _i)
      nb = step(last(acc), 50, 8)
      [step(first(acc), 50, 8), nb]
    end,
    [a, step(b, 50, 8)],
    range(6)
  )
  got = last(rounds)
  assert got.known == [crash_hash(c)]
  assert got.refused == []
  assert map((e) -> e["crash_hash"], immunity_entries(read_file(path))) ==
    [crash_hash(c)]
  again = step(
    {**got, link: emit(la, address(lb), "A#{json_stringify(alert_of(c))}")},
    50,
    4
  )
  assert again.wanted == {}
  rm(path)
end

test "an artifact that does not match its alert or its hash is refused, not immunized"
  d = crash_hash("def")
  c = fixture_crash("filesystem", d)
  a = json_read(json_stringify(alert_of(c)))
  assert refusal_of(c, crash_hash(c), a).nil?
  assert starts_with?(
    refusal_of(c, crash_hash("other"), a),
    "the artifact hashes to"
  )
  spaced = replace(c, ",", ", ")
  assert starts_with?(
    refusal_of(spaced, crash_hash(spaced), a),
    "the artifact is not canonical"
  )
  lying = assoc(a, "def_hash", crash_hash("someone else"))
  assert contains?(
    refusal_of(c, crash_hash(c), lying),
    "names a def_hash or class"
  )
  wire = fixture_crash("comm-flash", d)
  assert refusal_of(
    wire,
    crash_hash(wire),
    json_read(json_stringify(alert_of(wire)))
  ).nil?
  unnamed = fixture_crash("gpu", d)
  assert contains?(
    refusal_of(
      unnamed,
      crash_hash(unnamed),
      json_read(json_stringify(alert_of(unnamed)))
    ),
    "makes no kensa-immunity.v1 entry"
  )
end

test "gathered"
  assert gathered(
    node(link("127.0.0.1:0", {}), "/nonexistent/i.json"),
    {hash: "h", index: 0, count: 2, part: "x"}
  ).got == {"h" => {"0" => "x"}}
end

test "served"
  assert served(
    node(link("127.0.0.1:0", {}), "/nonexistent/i.json"),
    "127.0.0.1:9",
    "b3:x"
  ).link.flight == 0
end

test "tend"
  assert tend(node(link("127.0.0.1:0", {}), "/nonexistent/i.json"), 0).idle ==
    true
end

test "heed"
  assert heed(node(link("127.0.0.1:0", {}), "/nonexistent/i.json"), 0).wanted ==
    {}
end

test "hash_ok?"
  assert hash_ok?("b3:#{blake3_hex("x")}") == true
end

test "quiet_ms"
  assert quiet_ms == 2000
end

test "schema"
  assert schema == "kensa-immunity.v1"
end

test "framed"
  assert framed("n12:a:b") == {n: 12, body: "a:b"}
end

test "upto"
  assert upto([{n: 1}, {n: 3}, {n: 4}], 3, 0) == 2
end
