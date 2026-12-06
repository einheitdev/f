"""lease.py: one allocator, and which agents are alive, on a fake API
and a clock moved by hand."""

from f_agent import lease

from lbfakes import Api, Clock

def agent(api, clock, name, contested=True, duration=15.0, renew=2.0):
  leases = lease.Leases(clock)
  api.watch(name, leases)
  holder = lease.Holder(api.client(name), leases, lease.ALLOCATOR
                        if contested else lease.NODE_PREFIX + name, name,
                        duration, renew, contested=contested,
                        margin=5.0 if contested else None, monotonic=clock)
  return leases, holder

# -- the allocator's Lease ----------------------------------------------------

def test_the_first_to_ask_holds_the_lease_and_the_second_does_not():
  api, clock = Api(), Clock()
  _la, a = agent(api, clock, "a")
  _lb, b = agent(api, clock, "b")
  assert a.step() is True
  assert b.step() is False
  spec = api.leases["allocator"]["spec"]
  assert spec["holderIdentity"] == "a"
  assert spec["leaseDurationSeconds"] == 15
  assert spec["leaseTransitions"] == 0
  assert spec["renewTime"].endswith("Z") and "." in spec["renewTime"]

def test_a_holder_renews_and_nobody_takes_a_live_lease():
  api, clock = Api(), Clock()
  _la, a = agent(api, clock, "a")
  _lb, b = agent(api, clock, "b")
  a.step()
  for _ in range(40):
    clock.tick(1.0)
    assert a.step() is True
    assert b.step() is False
  assert api.leases["allocator"]["spec"]["holderIdentity"] == "a"
  # A write at most every `renew` seconds.
  writes = [c for c in api.calls if c[0] == "PUT"]
  assert 19 <= len(writes) <= 21

def test_a_dead_holder_is_replaced_after_the_lease_s_duration():
  api, clock = Api(), Clock()
  _la, a = agent(api, clock, "a")
  _lb, b = agent(api, clock, "b")
  a.step()
  took = None
  for second in range(1, 30):
    clock.tick(1.0)
    if b.step():
      took = second
      break
  assert took == 15
  spec = api.leases["allocator"]["spec"]
  assert spec["holderIdentity"] == "b" and spec["leaseTransitions"] == 1
  # "a" comes back from its pause: it sees the Lease is b's.
  assert a.step() is False and not a.holding()

def test_a_holder_that_cannot_renew_stops_believing_before_it_is_replaced():
  api, clock = Api(), Clock()
  _la, a = agent(api, clock, "a")
  _lb, b = agent(api, clock, "b")
  a.step()
  api.down.add("a")
  stopped = taken = None
  for second in range(1, 30):
    clock.tick(1.0)
    if not a.step() and stopped is None:
      stopped = second
    if b.step() and taken is None:
      taken = second
  # duration - margin, then the duration: never two at once.
  assert stopped == 10 and taken == 15

def test_two_that_race_for_a_dead_lease_do_not_both_win():
  api, clock = Api(), Clock()
  _la, a = agent(api, clock, "a")
  lb, b = agent(api, clock, "b")
  lc, c = agent(api, clock, "c")
  a.step()
  clock.tick(16.0)
  # "c" has not heard of "b"'s write when it makes its own.
  api.deaf.add("c")
  assert b.step() is True
  assert c.step() is False
  api.deaf.clear()
  api.resync("c")
  clock.tick(2.0)
  assert b.step() is True and c.step() is False
  assert lb.held("allocator") == lc.held("allocator") == "b"

def test_a_released_lease_is_taken_at_once():
  api, clock = Api(), Clock()
  _la, a = agent(api, clock, "a")
  _lb, b = agent(api, clock, "b")
  a.step()
  clock.tick(2.0)
  assert b.step() is False
  a.release()
  assert not a.holding()
  clock.tick(2.0)
  assert b.step() is True

def test_a_restarted_holder_has_its_lease_back_without_waiting():
  api, clock = Api(), Clock()
  _la, a = agent(api, clock, "a")
  a.step()
  clock.tick(1.0)
  _la2, again = agent(api, clock, "a")
  assert again.step() is True
  assert api.leases["allocator"]["spec"]["leaseTransitions"] == 0

def test_a_lease_deleted_under_its_holder_is_made_again():
  api, clock = Api(), Clock()
  la, a = agent(api, clock, "a")
  a.step()
  api.deaf.add("a")
  api.delete_lease("allocator")
  clock.tick(2.0)
  a.step()
  assert la.get("allocator") is None
  a.step()
  assert api.leases["allocator"]["spec"]["holderIdentity"] == "a"

# -- who is alive -------------------------------------------------------------

def node(api, clock, name):
  leases, holder = agent(api, clock, name, contested=False, duration=4.0,
                         renew=1.0)
  holder.annotations = {lease.INTERFACES: "eth0,lo"}
  return leases, holder, lease.Liveness(leases, name, 4.0)

def test_a_node_s_lease_says_it_is_alive_and_what_interfaces_it_has():
  api, clock = Api(), Clock()
  la, a, _ = node(api, clock, "a")
  lb, b, live_b = node(api, clock, "b")
  a.step()
  b.step()
  assert la.nodes() == lb.nodes() == {"a": ("eth0", "lo"),
                                      "b": ("eth0", "lo")}
  assert live_b.view(True, ("eth1",)) == {"a": ("eth0", "lo"),
                                          "b": ("eth1",)}
  assert not live_b.frozen

def test_a_node_that_stops_renewing_is_dead_after_the_duration():
  api, clock = Api(), Clock()
  _la, a, _ = node(api, clock, "a")
  _lb, b, live_b = node(api, clock, "b")
  a.step()
  b.step()
  gone = None
  for tenth in range(1, 80):
    clock.tick(0.1)
    b.step()
    if "a" not in live_b.view(True):
      gone = tenth / 10
      break
  assert gone == 4.0
  assert not live_b.frozen

def test_the_next_expiry_says_when_to_look_again():
  api, clock = Api(), Clock()
  la, a, _ = node(api, clock, "a")
  assert la.next_expiry() is None
  a.step()
  clock.tick(1.5)
  assert abs(la.next_expiry() - 2.5) < 1e-6
  clock.tick(3.0)
  assert la.next_expiry() is None

def test_a_node_that_gives_its_lease_up_is_dead_at_once():
  api, clock = Api(), Clock()
  _la, a, _ = node(api, clock, "a")
  lb, b, _ = node(api, clock, "b")
  changes = []
  lb.on_change = lambda: changes.append(1)
  a.step()
  b.step()
  assert "a" in lb.nodes()
  before = len(changes)
  a.release()
  assert "a" not in lb.nodes()
  assert len(changes) == before + 1

def test_a_renewal_is_no_change_but_a_new_holder_is():
  api, clock = Api(), Clock()
  la, a, _ = node(api, clock, "a")
  changes = []
  la.on_change = lambda: changes.append(1)
  a.step()
  n = len(changes)
  assert n >= 1
  for _ in range(5):
    clock.tick(1.0)
    a.step()
  assert len(changes) == n

def test_a_watch_that_shows_nothing_freezes_the_view():
  # The API is reachable for writes, but this node's watch is stuck:
  # the others' silence is not their death.
  api, clock = Api(), Clock()
  _la, a, _ = node(api, clock, "a")
  _lb, b, live_b = node(api, clock, "b")
  a.step()
  b.step()
  assert set(live_b.view(True)) == {"a", "b"}
  api.deaf.add("b")
  for _ in range(100):
    clock.tick(0.1)
    a.step()
    b.step()
    assert set(live_b.view(True)) == {"a", "b"}
  assert live_b.frozen
  # The watch is back: what it missed is judged on what it shows now.
  api.deaf.clear()
  api.resync("b")
  assert set(live_b.view(True)) == {"a", "b"} and not live_b.frozen

def test_an_api_outage_makes_nobody_dead():
  api, clock = Api(), Clock()
  _la, a, live_a = node(api, clock, "a")
  _lb, b, live_b = node(api, clock, "b")
  a.step()
  b.step()
  live_a.view(True)
  live_b.view(True)
  api.down |= {"a", "b"}
  api.deaf |= {"a", "b"}
  for _ in range(100):
    clock.tick(0.1)
    a.step()
    b.step()
    assert set(live_a.view(True)) == set(live_b.view(True)) == {"a", "b"}

def test_a_node_dead_while_the_watch_was_away_is_dead_when_it_returns():
  api, clock = Api(), Clock()
  _la, a, _ = node(api, clock, "a")
  _lb, b, live_b = node(api, clock, "b")
  a.step()
  b.step()
  live_b.view(True)
  api.deaf.add("b")
  clock.tick(10.0)
  b.step()
  assert "a" in live_b.view(True)
  api.deaf.clear()
  api.resync("b")
  assert set(live_b.view(True)) == {"b"}

def test_a_node_that_is_not_alive_itself_is_not_in_its_own_view():
  api, clock = Api(), Clock()
  _la, a, live_a = node(api, clock, "a")
  a.step()
  assert live_a.view(False) == {}
  assert live_a.view(True, ("eth0",)) == {"a": ("eth0",)}
