// SPDX-License-Identifier: GPL-2.0-only
/* Giving the firmware a connection the kernel has finished routing.
 *
 * The kernel offers every flow it accepts into its own software fast path to
 * each hardware back end registered on the table, and counts how many took it;
 * a back end that refuses one leaves it for the others and for software. So
 * this is a second back end beside the switch's, and neither needs to know the
 * other exists: the switch declines a flow that did not arrive on one of its
 * ports, and this declines one with no wireless end.
 *
 * The kernel offers the two directions of a connection separately and the
 * firmware wants a single rule carrying both. The two offers arrive one after
 * the other for the same connection, so the first is kept and the second
 * completes it. That is not merely convenient: the address a frame leaves
 * with in one direction appears only in that direction's offer, and a rule
 * built with the wrong one is accepted, acknowledged, and quietly delivers
 * every packet to the wrong station.
 *
 * Everything else the rule needs that the offer does not carry comes from the
 * connection the flow belongs to, which holds both tuples before and after
 * translation and, for TCP, the window the firmware has to keep checking
 * against once the kernel stops seeing the packets.
 */

#include <linux/cleanup.h>
#include <linux/etherdevice.h>
#include <linux/if_arp.h>
#include <linux/if_vlan.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/rhashtable.h>
#include <linux/soc/qcom/nss_wifi.h>
#include <net/flow_offload.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_acct.h>
#include <net/netfilter/nf_flow_table.h>
#include <net/dsa.h>
#include <net/pkt_cls.h>

#include "nss_drv.h"

/* Clamp the priority to the range the egress queues express; a higher value
 * selects no distinct queue. The shipped PPE flow back end bounds the same
 * tag the same way.
 */
#define NSS_FLOW_MAX_PRIORITY	15

/* All four VLAN slots say "no tag" before anything else is decided, the
 * same value the public host caller fills them with unconditionally.
 */
#define NSS_FLOW_VLAN_NONE	0xfff

/* What one direction of a connection contributes to the rule. The VLAN and
 * PPPoE fields are what this direction pushes, which is the other side's
 * encapsulation.
 */
struct nss_flow_dir {
	u8 mac[ETH_ALEN];	/* address the other direction delivers to */
	u8 smac[ETH_ALEN];
	int ifindex;		/* the device this direction arrives on */
	int ifnum;
	u32 mtu;
	u16 vid;
	u16 vtpid;		/* 0: untagged */
	u16 sid;
	bool pppoe;
	bool seen;
};

/* Message types and bodies of the PPPoE node (public nss_pppoe.h). */
#define NSS_PPPOE_MSG_SESSION_CREATE	0
#define NSS_PPPOE_MSG_SESSION_DESTROY	1
#define NSS_FLOW_PPPOE_HLEN		8

struct nss_pppoe_create_msg {
	s32 base_if_num;
	u32 mtu;
	u8 server_mac[ETH_ALEN];
	u8 local_mac[ETH_ALEN];
	u16 session_id;
};

struct nss_pppoe_destroy_msg {
	u16 session_id;
	u8 server_mac[ETH_ALEN];
	u8 local_mac[ETH_ALEN];
};

/* A firmware PPPoE session, shared by every
 * rule over the same session.
 */
struct nss_flow_pppoe {
	u16 sid;
	u8 server[ETH_ALEN];
	u8 local[ETH_ALEN];
	int port;
	u32 vlan_tag;		/* the rule carries it; 0 for none */
	int if_num;
	u32 ref;
};

/* ponytail: a fixed table, a router has one or two sessions */
static struct nss_flow_pppoe nss_flow_pppoe_tbl[4];

struct nss_flow_entry {
	struct rhash_head node;
	struct rcu_head rcu;	/* the debugfs walker holds no lock */
	unsigned long flow;
	struct nss_flow_dir dir[FLOW_OFFLOAD_DIR_MAX];
	u32 priority;
	u8 protocol;
	bool v6;
	bool installed;
	bool bridged;
	struct nss_flow_pppoe *pppoe;
	enum flow_offload_tuple_dir pppoe_dir;	/* the side that is PPPoE */
	u64 lastused;
	u64 cnt[4];	/* flow rx, flow tx, return rx, return tx */
	struct nf_conn *ct;	/* held for the counters */
	struct list_head dying;	/* on nss_flow_dying once withdrawn */
	unsigned long dying_until;
	bool withdrawing;	/* its destroy is waiting for the ack */
	union {
		struct nss_ipv4_5tuple t4;
		struct nss_ipv6_5tuple t6;
	};
};

static const struct rhashtable_params nss_flow_ht_params = {
	.head_offset	= offsetof(struct nss_flow_entry, node),
	.key_offset	= offsetof(struct nss_flow_entry, flow),
	.key_len	= sizeof(unsigned long),
	.automatic_shrinking = true,
};

static DEFINE_MUTEX(nss_flow_lock);

/* Entries whose rule was destroyed and whose last record has not come yet.
 * The firmware answers a destroy with a sync of reason DESTROY carrying what
 * the connection moved since its previous record; the entry waits here for
 * it, out of the table, so that nothing else matches it. The receive poll
 * takes entries off, the flow lock's holders put them on and reap them.
 */
static LIST_HEAD(nss_flow_dying);
static DEFINE_SPINLOCK(nss_flow_dying_lock);
static u32 nss_flow_destroy_early;	/* credited before the ack */
static u32 nss_flow_destroy_late;	/* credited after the ack */
static u32 nss_flow_destroy_lost;	/* never came */
#define NSS_FLOW_DYING_TIME	(2 * HZ)
static LIST_HEAD(nss_flow_blocks);
static struct rhashtable nss_flow_table;
static bool nss_flow_ready;
static struct nss_core *nss_flow_core;
/* Why a flow was not taken. A flow the firmware does not carry and a flow it
 * was never offered look the same from outside, and so do the several reasons
 * for the first, so each is counted where it is decided.
 */
enum nss_flow_reject {
	NSS_FLOW_REJECT_NOT_OURS,
	NSS_FLOW_REJECT_KEY,
	NSS_FLOW_REJECT_INTERFACE,
	NSS_FLOW_REJECT_ACTION,
	NSS_FLOW_REJECT_NO_MAC,
	NSS_FLOW_REJECT_NO_CT,
	NSS_FLOW_REJECT_FIRMWARE,
	NSS_FLOW_REJECT_MAX,
};

static const char *const nss_flow_reject_name[] = {
	"not-ours", "key", "interface", "action", "no-mac", "no-ct",
	"firmware",
};

static u32 nss_flow_pushed, nss_flow_bound, nss_flow_reject[NSS_FLOW_REJECT_MAX];
static int nss_flow_last_ifindex;

/* Where in the firmware a packet stopped and why it went to the host. */
struct nss_flow_node {
	const char *name;
	u32 iface, type, excep_off;
	struct nss_cmn_node_stats stats;
	unsigned int n;
	u32 excep[NSS_NODE_EXCEPTIONS_MAX];
};

static struct nss_flow_node nss_flow_nodes[] = {
	{ "eth_rx", NSS_INTERFACE_ETH_RX, NSS_ETH_RX_NODE_STATS_SYNC_MSG,
	  NSS_ETH_RX_NODE_EXCEPTIONS_OFF },
	{ "ipv4", NSS_INTERFACE_IPV4, NSS_IPV4_RX_NODE_STATS_SYNC_MSG,
	  NSS_IPV4_NODE_EXCEPTIONS_OFF },
	{ "ipv6", NSS_INTERFACE_IPV6, NSS_IPV6_RX_NODE_STATS_SYNC_MSG,
	  NSS_IPV6_NODE_EXCEPTIONS_OFF },
};

static bool nss_flow_node_sync(u32 iface, const struct nss_cmn_msg *ncm,
			       u32 len)
{
	struct nss_flow_node *nd;
	size_t off;

	for (nd = nss_flow_nodes; nd < nss_flow_nodes + ARRAY_SIZE(nss_flow_nodes); nd++) {
		if (nd->iface != iface || nd->type != ncm->type)
			continue;

		/* The buffer can be longer than the message it carries. */
		len = min_t(u32, len, sizeof(*ncm) + ncm->len);
		off = sizeof(*ncm) + nd->excep_off;
		if (len <= off)
			return true;

		memcpy(&nd->stats, ncm + 1, sizeof(nd->stats));
		nd->n = min_t(unsigned int, (len - off) / 4,
			      NSS_NODE_EXCEPTIONS_MAX);
		memcpy(nd->excep, (const u8 *)ncm + off, nd->n * 4);
		return true;
	}

	return false;
}

/* The last few connections that were not taken, with the tuple of each.
 * The counters say how often a reason fires but not for which connection,
 * and a box carrying ordinary traffic fires most of them for flows nobody
 * asked about - so a reason on its own cannot answer why one particular
 * flow stayed in software.
 */
struct nss_flow_reject_rec {
	union nf_inet_addr sip, dip;
	__be16 sport, dport;
	u8 l3proto, proto, dir, why;
	u32 detail;
};

static struct nss_flow_reject_rec nss_flow_rej[8];
static u32 nss_flow_rej_seen;

static int nss_flow_reject_at(enum nss_flow_reject why, int ret,
			      struct flow_cls_offload *f, u32 detail)
{
	struct nss_flow_reject_rec *r;
	struct flow_offload_tuple *t;

	nss_flow_reject[why]++;

	if (!f)
		return ret;

	t = (struct flow_offload_tuple *)f->cookie;
	r = &nss_flow_rej[nss_flow_rej_seen++ % ARRAY_SIZE(nss_flow_rej)];
	r->why = why;
	r->dir = t->dir;
	r->l3proto = t->l3proto;
	r->proto = t->l4proto;
	r->sip.in6 = t->src_v6;
	r->dip.in6 = t->dst_v6;
	r->sport = t->src_port;
	r->dport = t->dst_port;
	r->detail = detail;

	return ret;
}

void nss_flow_bind(struct nss_core *core)
{
	guard(mutex)(&nss_flow_lock);
	/* nss_flow_takes() reads it under RCU only. */
	WRITE_ONCE(nss_flow_core, core);
}

/* The connection an offer belongs to.
 *
 * The kernel names a direction by the address of its tuple, and the tuple says
 * which direction it is, so the connection is the same tuple array walked back
 * to its first element.
 */
static struct flow_offload *nss_flow_of(unsigned long cookie)
{
	const struct flow_offload_tuple *t = (const void *)cookie;
	struct flow_offload_tuple_rhash *th;

	th = container_of(t, struct flow_offload_tuple_rhash, tuple);

	return container_of(th - t->dir, struct flow_offload, tuplehash[0]);
}

static enum flow_offload_tuple_dir nss_flow_dir_of(unsigned long cookie)
{
	const struct flow_offload_tuple *t = (const void *)cookie;

	return t->dir;
}

/* The firmware's number for a network device, and its maximum frame size.
 *
 * The driver already holds one device per interface it has given the
 * firmware - a switch port it armed, a virtual device it created for a
 * radio - so the number is where the device is found rather than anything
 * that has to be derived.
 */
int nss_flow_ifnum(struct nss_core *core, int ifindex, u32 *mtu)
{
	int i;

	guard(rcu)();

	/* A mesh device is bound to two nodes; flows go to the one that
	 * builds the mesh header.
	 */
	i = nss_mesh_ifnum(ifindex);
	if (i >= 0) {
		struct net_device *dev = rcu_dereference(core->iface[i]);

		if (!dev)
			return -ENODEV;
		*mtu = dev->mtu;
		return i;
	}

	for (i = 0; i < NSS_INTERFACE_MAX; i++) {
		struct net_device *dev = rcu_dereference(core->iface[i]);

		if (!dev || dev->ifindex != ifindex)
			continue;
		/* A switch port has an interface number so the firmware can
		 * hand it an exception, which says nothing about whether the
		 * firmware may transmit there. Only an armed port belongs in a
		 * rule: the firmware accepts one naming an unarmed port and
		 * then injects into a fabric path the host still owns.
		 */
		if (dsa_user_dev_check(dev) && !(core->phys_armed & BIT(i)))
			return -EPERM;
		*mtu = dev->mtu;
		return i;
	}

	return -ENODEV;
}

static bool nss_flow_is_wireless(int ifindex)
{
	struct net_device *dev;

	guard(rcu)();

	dev = dev_get_by_index_rcu(&init_net, ifindex);

	return dev && dev->ieee80211_ptr;
}

/* A connection this firmware may carry has a station or a modem at one end;
 * between two switch ports the switch carries it.
 */
static bool nss_flow_is_ours(int ifindex)
{
	return nss_flow_is_wireless(ifindex) || nss_redir_bound(ifindex);
}

/* Why an offer was not taken, and the detail nss_flow_reject_at() records. */
struct nss_flow_why {
	enum nss_flow_reject why;
	u32 detail;
};

static int nss_flow_refuse(struct nss_flow_why *w, enum nss_flow_reject why,
			   int ret, u32 detail)
{
	w->why = why;
	w->detail = detail;

	return ret;
}

/* Everything the firmware is told about one direction, out of that
 * direction's own offer. Nothing is recorded, so that an offer the switch
 * driver asks about is judged the same way.
 */
static int nss_flow_parse_dir(struct nss_core *core, struct nss_flow_dir *d,
			      u32 *priority, struct flow_cls_offload *f,
			      struct nss_flow_why *w)
{
	struct flow_rule *rule = flow_cls_offload_flow_rule(f);
	struct flow_match_meta meta;
	struct flow_action_entry *act;
	struct net_device *out = NULL;
	struct ethhdr eth = {};
	int i;

	*d = (struct nss_flow_dir){};

	if (!flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_META))
		return nss_flow_refuse(w, NSS_FLOW_REJECT_KEY, -EOPNOTSUPP, 0);

	flow_rule_match_meta(rule, &meta);
	d->ifindex = meta.key->ingress_ifindex;
	d->ifnum = nss_flow_ifnum(core, meta.key->ingress_ifindex, &d->mtu);
	if (d->ifnum < 0)
		return nss_flow_refuse(w, NSS_FLOW_REJECT_INTERFACE, d->ifnum,
				       meta.key->ingress_ifindex);

	flow_action_for_each(i, act, &rule->action) {
		switch (act->id) {
		case FLOW_ACTION_MANGLE:
			if (act->mangle.htype != FLOW_ACT_MANGLE_HDR_TYPE_ETH)
				break;
			/* The kernel rewrites the header as two words at
			 * fixed offsets, so the address is read back out of
			 * a header rather than out of the action.
			 */
			if (act->mangle.offset > sizeof(eth) - sizeof(u32))
				return nss_flow_refuse(w, NSS_FLOW_REJECT_ACTION,
						       -EOPNOTSUPP, act->id);
			*(u32 *)((u8 *)&eth + act->mangle.offset) =
				(*(u32 *)((u8 *)&eth + act->mangle.offset) &
				 ~act->mangle.mask) | act->mangle.val;
			break;
		case FLOW_ACTION_PRIORITY:
			*priority = min_t(u32, act->priority,
					  NSS_FLOW_MAX_PRIORITY);
			break;
		case FLOW_ACTION_VLAN_PUSH:
			/* One tag: the rule has one VLAN slot per side. */
			if (d->vtpid)
				return nss_flow_refuse(w, NSS_FLOW_REJECT_ACTION,
						       -EOPNOTSUPP, act->id);
			d->vid = act->vlan.vid;
			d->vtpid = ntohs(act->vlan.proto);
			break;
		case FLOW_ACTION_PPPOE_PUSH:
			d->sid = act->pppoe.sid;
			d->pppoe = true;
			break;
		case FLOW_ACTION_REDIRECT:
			out = act->dev;
			break;
		case FLOW_ACTION_VLAN_POP:
		case FLOW_ACTION_CSUM:
			break;
		default:
			/* A tunnel, a VLAN or an encapsulation this rule has
			 * no field for. Leaving the flow in software is the
			 * only honest answer.
			 */
			dev_dbg_ratelimited(core->dev,
					    "flow declined: action %d, ingress %d\n",
					    act->id,
					    meta.key->ingress_ifindex);
			return nss_flow_refuse(w, NSS_FLOW_REJECT_ACTION,
					       -EOPNOTSUPP, act->id);
		}
	}

	/* A modem's device has no header to build, so its neighbours carry
	 * no address. The frame the firmware builds for it is taken off
	 * before the modem sees the packet; the device's own address is as
	 * good as any.
	 */
	if (!is_valid_ether_addr(eth.h_dest) && out &&
	    out->type == ARPHRD_RAWIP && nss_redir_bound(out->ifindex)) {
		ether_addr_copy(eth.h_dest, out->dev_addr);
		if (!is_valid_ether_addr(eth.h_source))
			ether_addr_copy(eth.h_source, out->dev_addr);
	}

	if (!is_valid_ether_addr(eth.h_dest))
		return nss_flow_refuse(w, NSS_FLOW_REJECT_NO_MAC, -EOPNOTSUPP, 0);

	/* The address this direction delivers to is the one the firmware
	 * needs for the connection's other half.
	 */
	ether_addr_copy(d->mac, eth.h_dest);
	ether_addr_copy(d->smac, eth.h_source);
	d->seen = true;

	return 0;
}

static int nss_flow_take_dir(struct nss_core *core, struct nss_flow_entry *e,
			     enum flow_offload_tuple_dir dir,
			     struct flow_cls_offload *f)
{
	struct nss_flow_why w;
	int ret;

	/* A refresh offers the same direction again. */
	ret = nss_flow_parse_dir(core, &e->dir[dir], &e->priority, f, &w);
	if (!ret)
		return 0;

	if (w.why == NSS_FLOW_REJECT_INTERFACE)
		nss_flow_last_ifindex = w.detail;

	return nss_flow_reject_at(w.why, ret, f, w.detail);
}

static void nss_flow_mac(u16 out[3], const u8 *mac)
{
	memcpy(out, mac, ETH_ALEN);
}

int nss_flow_dyn_alloc(struct nss_core *core, u32 type)
{
	struct nss_dynamic_interface_msg d = {};
	int ret;

	d.cm.interface = NSS_INTERFACE_DYNAMIC;
	d.cm.type = NSS_DYNAMIC_INTERFACE_ALLOC_NODE;
	d.msg.alloc_node.type = type;
	ret = nss_msg_send(core, &d, sizeof(d));
	if (ret)
		return ret;
	if (d.msg.alloc_node.if_num < 0 ||
	    d.msg.alloc_node.if_num >= NSS_INTERFACE_MAX)
		return -ERANGE;

	return d.msg.alloc_node.if_num;
}

void nss_flow_dyn_free(struct nss_core *core, u32 type, int if_num)
{
	struct nss_dynamic_interface_msg d = {};

	d.cm.interface = NSS_INTERFACE_DYNAMIC;
	d.cm.type = NSS_DYNAMIC_INTERFACE_DEALLOC_NODE;
	d.msg.dealloc_node.type = type;
	d.msg.dealloc_node.if_num = if_num;
	nss_msg_send(core, &d, sizeof(d));
}

static void nss_flow_pppoe_put(struct nss_core *core, struct nss_flow_pppoe *p)
{
	struct nss_pppoe_destroy_msg dm = {};

	if (--p->ref)
		return;

	dm.session_id = p->sid;
	ether_addr_copy(dm.server_mac, p->server);
	ether_addr_copy(dm.local_mac, p->local);
	nss_phys_msg(core, p->if_num, NSS_PPPOE_MSG_SESSION_DESTROY, &dm,
		     sizeof(dm));
	nss_flow_dyn_free(core, NSS_DYNAMIC_INTERFACE_TYPE_PPPOE, p->if_num);
}

/* A session on @port, created on first use and shared by every rule over it.
 *
 * The firmware parses a VLAN tag inline and the rule carries the tag, so no
 * VLAN node is needed. No base interface is named: given one, the firmware
 * also writes the session and an L3 interface of its own into the PPE tables
 * qca_ppe owns, and wired flows over the session then fail the source
 * interface check.
 */
static struct nss_flow_pppoe *nss_flow_pppoe_ref(struct nss_core *core, u16 sid,
						 const u8 *server,
						 const u8 *local, int port,
						 u32 mtu, u32 tag)
{
	struct nss_pppoe_create_msg cm = {};
	struct nss_flow_pppoe *p, *free = NULL;
	int i, ret;

	for (i = 0; i < ARRAY_SIZE(nss_flow_pppoe_tbl); i++) {
		p = &nss_flow_pppoe_tbl[i];
		if (!p->ref) {
			free = free ?: p;
			continue;
		}
		if (p->sid == sid && p->port == port && p->vlan_tag == tag &&
		    ether_addr_equal(p->server, server)) {
			p->ref++;
			return p;
		}
	}
	if (!free)
		return ERR_PTR(-ENOSPC);
	p = free;

	ret = nss_flow_dyn_alloc(core, NSS_DYNAMIC_INTERFACE_TYPE_PPPOE);
	if (ret < 0)
		return ERR_PTR(ret);
	p->if_num = ret;

	cm.base_if_num = -1;
	cm.mtu = mtu - NSS_FLOW_PPPOE_HLEN;
	ether_addr_copy(cm.server_mac, server);
	ether_addr_copy(cm.local_mac, local);
	cm.session_id = sid;
	ret = nss_phys_msg(core, p->if_num, NSS_PPPOE_MSG_SESSION_CREATE, &cm,
			   sizeof(cm));
	if (ret) {
		nss_flow_dyn_free(core, NSS_DYNAMIC_INTERFACE_TYPE_PPPOE,
				  p->if_num);
		return ERR_PTR(ret);
	}

	p->sid = sid;
	ether_addr_copy(p->server, server);
	ether_addr_copy(p->local, local);
	p->port = port;
	p->vlan_tag = tag;
	p->ref = 1;

	return p;
}

int nss_flow_pppoe_hold(struct nss_core *core, u16 sid, const u8 *server,
			const u8 *local, int port, u32 mtu, u32 tag)
{
	struct nss_flow_pppoe *p;

	guard(mutex)(&nss_flow_lock);
	p = nss_flow_pppoe_ref(core, sid, server, local, port, mtu, tag);

	return IS_ERR(p) ? PTR_ERR(p) : p->if_num;
}

void nss_flow_pppoe_drop(struct nss_core *core, int if_num)
{
	int i;

	guard(mutex)(&nss_flow_lock);
	for (i = 0; i < ARRAY_SIZE(nss_flow_pppoe_tbl); i++) {
		if (nss_flow_pppoe_tbl[i].ref &&
		    nss_flow_pppoe_tbl[i].if_num == if_num) {
			nss_flow_pppoe_put(core, &nss_flow_pppoe_tbl[i]);
			return;
		}
	}
}

/* Whether the connection's encapsulation, as each direction pushes it, is one
 * a rule is given for: at most one PPPoE side, and a VLAN only beside one.
 */
static bool nss_flow_encap_ok(const struct nss_flow_dir *o,
			      const struct nss_flow_dir *r)
{
	/* ponytail: VLAN without PPPoE is not offloaded yet */
	if (o->pppoe == r->pppoe)
		return !o->pppoe && !o->vtpid && !r->vtpid;

	return true;
}

/* The session the PPPoE side of @e rides on. The direction that pushes the
 * PPPoE header carries the concentrator's address as its destination and
 * ours as its source.
 */
static int nss_flow_pppoe_take(struct nss_core *core, struct nss_flow_entry *e)
{
	struct nss_flow_dir *o = &e->dir[FLOW_OFFLOAD_DIR_ORIGINAL];
	struct nss_flow_dir *r = &e->dir[FLOW_OFFLOAD_DIR_REPLY];
	struct nss_flow_dir *push, *wan;
	struct nss_flow_pppoe *p;
	u32 tag;

	/* A rule pushed again keeps the session it already holds. */
	if (e->pppoe)
		return 0;

	if (!nss_flow_encap_ok(o, r))
		return -EOPNOTSUPP;
	if (o->pppoe == r->pppoe)
		return 0;

	push = o->pppoe ? o : r;
	wan = o->pppoe ? r : o;
	e->pppoe_dir = o->pppoe ? FLOW_OFFLOAD_DIR_REPLY :
				  FLOW_OFFLOAD_DIR_ORIGINAL;
	tag = push->vtpid ? (u32)push->vtpid << 16 | push->vid : 0;

	p = nss_flow_pppoe_ref(core, push->sid, push->mac, push->smac,
			       wan->ifnum, wan->mtu, tag);
	if (IS_ERR(p))
		return PTR_ERR(p);
	e->pppoe = p;

	return 0;
}

/* What the rule says about each side's encapsulation, the way the public host
 * caller fills it: the tag inline, the session node as the next hop, the
 * port as the interface.
 */
struct nss_flow_encap {
	u32 vlan[FLOW_OFFLOAD_DIR_MAX];
	int pppoe[FLOW_OFFLOAD_DIR_MAX];	/* session interface, or -1 */
};

static void nss_flow_encap_get(const struct nss_flow_entry *e,
			       struct nss_flow_encap *x)
{
	int side;

	for (side = 0; side < FLOW_OFFLOAD_DIR_MAX; side++) {
		/* A side's encapsulation is what the other direction pushes. */
		const struct nss_flow_dir *push = &e->dir[!side];

		if (push->vtpid)
			x->vlan[side] = (u32)push->vtpid << 16 | push->vid;
		else
			x->vlan[side] = NSS_FLOW_VLAN_NONE;
		x->pppoe[side] = e->pppoe && e->pppoe_dir == side ?
				 e->pppoe->if_num : -1;
	}
}

static int nss_flow_send_v4(struct nss_core *core, struct nss_flow_entry *e,
			    struct nf_conn *ct, u32 *fw_err)
{
	const struct nf_conntrack_tuple *o, *r;
	struct nss_ipv4_rule_create_msg *c;
	struct nss_flow_encap x;
	struct nss_ipv4_msg *m __free(kfree) =
		kzalloc(sizeof(*m), GFP_KERNEL);
	int ret;

	if (!m)
		return -ENOMEM;

	o = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	r = &ct->tuplehash[IP_CT_DIR_REPLY].tuple;
	c = &m->msg.rule_create;

	/* The firmware matches on host-endian words. */
	c->tuple.protocol = e->protocol;
	c->tuple.flow_ip = ntohl(o->src.u3.ip);
	c->tuple.flow_ident = ntohs(o->src.u.all);
	c->tuple.return_ip = ntohl(o->dst.u3.ip);
	c->tuple.return_ident = ntohs(o->dst.u.all);

	/* Translation is what the connection's two tuples differ by: the
	 * reply's destination is where the flow direction is rewritten to,
	 * and the reply's source is where the return direction comes from.
	 */
	c->conn_rule.flow_ip_xlate = ntohl(r->dst.u3.ip);
	c->conn_rule.flow_ident_xlate = ntohs(r->dst.u.all);
	c->conn_rule.return_ip_xlate = ntohl(r->src.u3.ip);
	c->conn_rule.return_ident_xlate = ntohs(r->src.u.all);

	nss_flow_mac(c->conn_rule.flow_mac,
		     e->dir[FLOW_OFFLOAD_DIR_REPLY].mac);
	nss_flow_mac(c->conn_rule.return_mac,
		     e->dir[FLOW_OFFLOAD_DIR_ORIGINAL].mac);

	c->conn_rule.flow_interface_num =
		e->dir[FLOW_OFFLOAD_DIR_ORIGINAL].ifnum;
	c->conn_rule.return_interface_num =
		e->dir[FLOW_OFFLOAD_DIR_REPLY].ifnum;
	c->conn_rule.flow_mtu = e->dir[FLOW_OFFLOAD_DIR_ORIGINAL].mtu;
	c->conn_rule.return_mtu = e->dir[FLOW_OFFLOAD_DIR_REPLY].mtu;

	c->vlan_primary_rule.ingress_vlan_tag = NSS_FLOW_VLAN_NONE;
	c->vlan_primary_rule.egress_vlan_tag = NSS_FLOW_VLAN_NONE;
	c->vlan_secondary_rule.ingress_vlan_tag = NSS_FLOW_VLAN_NONE;
	c->vlan_secondary_rule.egress_vlan_tag = NSS_FLOW_VLAN_NONE;

	c->qos_rule.flow_qos_tag = e->priority;
	c->qos_rule.return_qos_tag = e->priority;

	/* Left zero the nexthop fields name interface 0 and the frames go
	 * there, so they repeat the connection rule's interfaces. The public
	 * host caller sets them the same way.
	 */
	c->nexthop_rule.flow_nexthop = c->conn_rule.flow_interface_num;
	c->nexthop_rule.return_nexthop = c->conn_rule.return_interface_num;

	c->rule_flags = e->bridged ? NSS_IPV4_RULE_CREATE_FLAG_BRIDGE_FLOW :
				     NSS_IPV4_RULE_CREATE_FLAG_ROUTED;
	c->valid_flags = NSS_IPV4_RULE_CREATE_CONN_VALID |
			 NSS_IPV4_RULE_CREATE_QOS_VALID |
			 NSS_IPV4_RULE_CREATE_NEXTHOP_VALID;

	nss_flow_encap_get(e, &x);
	if (x.vlan[0] != NSS_FLOW_VLAN_NONE || x.vlan[1] != NSS_FLOW_VLAN_NONE) {
		c->vlan_primary_rule.ingress_vlan_tag = x.vlan[0];
		c->vlan_primary_rule.egress_vlan_tag = x.vlan[1];
		c->valid_flags |= NSS_IPV4_RULE_CREATE_VLAN_VALID;
	}
	if (x.pppoe[0] >= 0) {
		c->pppoe_rule.flow_if_exist = 1;
		c->pppoe_rule.flow_if_num = x.pppoe[0];
		c->nexthop_rule.flow_nexthop = x.pppoe[0];
		c->conn_rule.flow_mtu -= NSS_FLOW_PPPOE_HLEN;
		c->valid_flags |= NSS_IPV4_RULE_CREATE_PPPOE_VALID;
	}
	if (x.pppoe[1] >= 0) {
		c->pppoe_rule.return_if_exist = 1;
		c->pppoe_rule.return_if_num = x.pppoe[1];
		c->nexthop_rule.return_nexthop = x.pppoe[1];
		c->conn_rule.return_mtu -= NSS_FLOW_PPPOE_HLEN;
		c->valid_flags |= NSS_IPV4_RULE_CREATE_PPPOE_VALID;
	}

	if (e->protocol == IPPROTO_TCP) {
		spin_lock_bh(&ct->lock);
		c->tcp_rule.flow_window_scale = ct->proto.tcp.seen[IP_CT_DIR_ORIGINAL].td_scale;
		c->tcp_rule.flow_max_window = ct->proto.tcp.seen[IP_CT_DIR_ORIGINAL].td_maxwin;
		c->tcp_rule.flow_end = ct->proto.tcp.seen[IP_CT_DIR_ORIGINAL].td_end;
		c->tcp_rule.flow_max_end = ct->proto.tcp.seen[IP_CT_DIR_ORIGINAL].td_maxend;
		c->tcp_rule.return_window_scale = ct->proto.tcp.seen[IP_CT_DIR_REPLY].td_scale;
		c->tcp_rule.return_max_window = ct->proto.tcp.seen[IP_CT_DIR_REPLY].td_maxwin;
		c->tcp_rule.return_end = ct->proto.tcp.seen[IP_CT_DIR_REPLY].td_end;
		c->tcp_rule.return_max_end = ct->proto.tcp.seen[IP_CT_DIR_REPLY].td_maxend;
		spin_unlock_bh(&ct->lock);
		c->valid_flags |= NSS_IPV4_RULE_CREATE_TCP_VALID;
		/* Both directions are marked liberal when the flow is handed
		 * over, so a window snapshot from before the handoff must
		 * not be enforced against packets it never saw.
		 */
		c->rule_flags |= NSS_IPV4_RULE_CREATE_FLAG_NO_SEQ_CHECK;
	}

	e->t4 = c->tuple;

	m->cm.interface = NSS_INTERFACE_IPV4;
	m->cm.type = NSS_IPV4_TX_CREATE_RULE_MSG;
	ret = nss_msg_send(core, m, offsetof(struct nss_ipv4_msg, msg) +
				    sizeof(*c));
	if (m->cm.error) {
		*fw_err = m->cm.error;
		dev_warn_ratelimited(core->dev,
				     "v4 rule refused: error %u proto %u if %d->%d\n",
				     m->cm.error, e->protocol,
				     c->conn_rule.flow_interface_num,
				     c->conn_rule.return_interface_num);
		if (!ret)
			ret = -EIO;
	}

	return ret;
}

/* The rule carries each address word in host order, as the interface
 * requires; an address written any other way never matches. The public host
 * caller does the same per-word ntohl.
 */
static void nss_flow_addr6(u32 out[4], const union nf_inet_addr *in)
{
	int i;

	for (i = 0; i < 4; i++)
		out[i] = ntohl(in->ip6[i]);
}

static int nss_flow_send_v6(struct nss_core *core, struct nss_flow_entry *e,
			    struct nf_conn *ct, u32 *fw_err)
{
	const struct nf_conntrack_tuple *o;
	struct nss_ipv6_rule_create_msg *c;
	struct nss_flow_encap x;
	struct nss_ipv6_msg *m __free(kfree) =
		kzalloc(sizeof(*m), GFP_KERNEL);
	int ret;

	if (!m)
		return -ENOMEM;

	o = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	c = &m->msg.rule_create;

	c->tuple.protocol = e->protocol;
	nss_flow_addr6(c->tuple.flow_ip, &o->src.u3);
	c->tuple.flow_ident = ntohs(o->src.u.all);
	nss_flow_addr6(c->tuple.return_ip, &o->dst.u3);
	c->tuple.return_ident = ntohs(o->dst.u.all);

	nss_flow_mac(c->conn_rule.flow_mac,
		     e->dir[FLOW_OFFLOAD_DIR_REPLY].mac);
	nss_flow_mac(c->conn_rule.return_mac,
		     e->dir[FLOW_OFFLOAD_DIR_ORIGINAL].mac);

	c->conn_rule.flow_interface_num =
		e->dir[FLOW_OFFLOAD_DIR_ORIGINAL].ifnum;
	c->conn_rule.return_interface_num =
		e->dir[FLOW_OFFLOAD_DIR_REPLY].ifnum;
	c->conn_rule.flow_mtu = e->dir[FLOW_OFFLOAD_DIR_ORIGINAL].mtu;
	c->conn_rule.return_mtu = e->dir[FLOW_OFFLOAD_DIR_REPLY].mtu;

	c->vlan_primary_rule.ingress_vlan_tag = NSS_FLOW_VLAN_NONE;
	c->vlan_primary_rule.egress_vlan_tag = NSS_FLOW_VLAN_NONE;
	c->vlan_secondary_rule.ingress_vlan_tag = NSS_FLOW_VLAN_NONE;
	c->vlan_secondary_rule.egress_vlan_tag = NSS_FLOW_VLAN_NONE;

	c->qos_rule.flow_qos_tag = e->priority;
	c->qos_rule.return_qos_tag = e->priority;

	c->nexthop_rule.flow_nexthop = c->conn_rule.flow_interface_num;
	c->nexthop_rule.return_nexthop = c->conn_rule.return_interface_num;

	c->rule_flags = e->bridged ? NSS_IPV6_RULE_CREATE_FLAG_BRIDGE_FLOW :
				     NSS_IPV6_RULE_CREATE_FLAG_ROUTED;
	c->valid_flags = NSS_IPV6_RULE_CREATE_CONN_VALID |
			 NSS_IPV6_RULE_CREATE_QOS_VALID |
			 NSS_IPV6_RULE_CREATE_NEXTHOP_VALID;

	nss_flow_encap_get(e, &x);
	if (x.vlan[0] != NSS_FLOW_VLAN_NONE || x.vlan[1] != NSS_FLOW_VLAN_NONE) {
		c->vlan_primary_rule.ingress_vlan_tag = x.vlan[0];
		c->vlan_primary_rule.egress_vlan_tag = x.vlan[1];
		c->valid_flags |= NSS_IPV6_RULE_CREATE_VLAN_VALID;
	}
	if (x.pppoe[0] >= 0) {
		c->pppoe_rule.flow_if_exist = 1;
		c->pppoe_rule.flow_if_num = x.pppoe[0];
		c->nexthop_rule.flow_nexthop = x.pppoe[0];
		c->conn_rule.flow_mtu -= NSS_FLOW_PPPOE_HLEN;
		c->valid_flags |= NSS_IPV6_RULE_CREATE_PPPOE_VALID;
	}
	if (x.pppoe[1] >= 0) {
		c->pppoe_rule.return_if_exist = 1;
		c->pppoe_rule.return_if_num = x.pppoe[1];
		c->nexthop_rule.return_nexthop = x.pppoe[1];
		c->conn_rule.return_mtu -= NSS_FLOW_PPPOE_HLEN;
		c->valid_flags |= NSS_IPV6_RULE_CREATE_PPPOE_VALID;
	}

	if (e->protocol == IPPROTO_TCP) {
		spin_lock_bh(&ct->lock);
		c->tcp_rule.flow_window_scale = ct->proto.tcp.seen[IP_CT_DIR_ORIGINAL].td_scale;
		c->tcp_rule.flow_max_window = ct->proto.tcp.seen[IP_CT_DIR_ORIGINAL].td_maxwin;
		c->tcp_rule.flow_end = ct->proto.tcp.seen[IP_CT_DIR_ORIGINAL].td_end;
		c->tcp_rule.flow_max_end = ct->proto.tcp.seen[IP_CT_DIR_ORIGINAL].td_maxend;
		c->tcp_rule.return_window_scale = ct->proto.tcp.seen[IP_CT_DIR_REPLY].td_scale;
		c->tcp_rule.return_max_window = ct->proto.tcp.seen[IP_CT_DIR_REPLY].td_maxwin;
		c->tcp_rule.return_end = ct->proto.tcp.seen[IP_CT_DIR_REPLY].td_end;
		c->tcp_rule.return_max_end = ct->proto.tcp.seen[IP_CT_DIR_REPLY].td_maxend;
		spin_unlock_bh(&ct->lock);
		c->valid_flags |= NSS_IPV6_RULE_CREATE_TCP_VALID;
		c->rule_flags |= NSS_IPV6_RULE_CREATE_FLAG_NO_SEQ_CHECK;
	}

	e->t6 = c->tuple;

	m->cm.interface = NSS_INTERFACE_IPV6;
	m->cm.type = NSS_IPV6_TX_CREATE_RULE_MSG;
	ret = nss_msg_send(core, m, offsetof(struct nss_ipv6_msg, msg) +
				    sizeof(*c));
	if (m->cm.error) {
		*fw_err = m->cm.error;
		dev_warn_ratelimited(core->dev,
				     "v6 rule refused: error %u proto %u if %d->%d\n",
				     m->cm.error, e->protocol,
				     c->conn_rule.flow_interface_num,
				     c->conn_rule.return_interface_num);
		if (!ret)
			ret = -EIO;
	}

	return ret;
}

static void nss_flow_withdraw(struct nss_core *core, struct nss_flow_entry *e)
{
	if (!e->installed)
		return;

	if (e->v6) {
		struct nss_ipv6_msg *m __free(kfree) =
			kzalloc(sizeof(*m), GFP_KERNEL);

		if (!m)
			return;
		m->msg.rule_destroy.tuple = e->t6;
		m->cm.interface = NSS_INTERFACE_IPV6;
		m->cm.type = NSS_IPV6_TX_DESTROY_RULE_MSG;
		/* A connection the firmware already dropped is gone either way. */
		if (nss_msg_send_quiet(core, m, offsetof(struct nss_ipv6_msg, msg) +
					   sizeof(m->msg.rule_destroy)) &&
		    m->cm.error != NSS_IPV6_DR_NO_CONNECTION_ENTRY_ERROR)
			dev_warn_ratelimited(core->dev,
					     "v6 rule destroy refused: error %u\n",
					     m->cm.error);
	} else {
		struct nss_ipv4_msg *m __free(kfree) =
			kzalloc(sizeof(*m), GFP_KERNEL);

		if (!m)
			return;
		m->msg.rule_destroy.tuple = e->t4;
		m->cm.interface = NSS_INTERFACE_IPV4;
		m->cm.type = NSS_IPV4_TX_DESTROY_RULE_MSG;
		if (nss_msg_send_quiet(core, m, offsetof(struct nss_ipv4_msg, msg) +
					   sizeof(m->msg.rule_destroy)) &&
		    m->cm.error != NSS_IPV4_DR_NO_CONNECTION_ENTRY_ERROR)
			dev_warn_ratelimited(core->dev,
					     "v4 rule destroy refused: error %u\n",
					     m->cm.error);
	}

	e->installed = false;
}

/* The receive poll may still be adding a record to the connection. */
static void nss_flow_free_rcu(struct rcu_head *head)
{
	struct nss_flow_entry *e = container_of(head, struct nss_flow_entry, rcu);

	if (e->ct)
		nf_ct_put(e->ct);
	kfree(e);
}

/* Free the dying entries whose record did not come in time, or all of them
 * with @all, when the core that would send them is gone.
 */
static void nss_flow_dying_reap(bool all)
{
	struct nss_flow_entry *e, *tmp;
	LIST_HEAD(gone);

	spin_lock_bh(&nss_flow_dying_lock);
	list_for_each_entry_safe(e, tmp, &nss_flow_dying, dying)
		if (all || time_after(jiffies, e->dying_until))
			list_move(&e->dying, &gone);
	spin_unlock_bh(&nss_flow_dying_lock);

	list_for_each_entry_safe(e, tmp, &gone, dying) {
		nss_flow_destroy_lost++;
		call_rcu(&e->rcu, nss_flow_free_rcu);
	}
}

/* Take @e out of the table and destroy its rule. A rule the firmware still
 * held is answered with its last record, which the receive poll credits from
 * the dying list, where the entry waits from before the destroy is sent, so
 * that a record that comes before the ack finds it too.
 */
static void nss_flow_forget(struct nss_core *core, struct nss_flow_entry *e)
{
	bool wait = e->installed && e->ct;

	rhashtable_remove_fast(&nss_flow_table, &e->node, nss_flow_ht_params);
	nss_flow_dying_reap(false);
	if (wait) {
		e->dying_until = jiffies + NSS_FLOW_DYING_TIME;
		WRITE_ONCE(e->withdrawing, true);
		spin_lock_bh(&nss_flow_dying_lock);
		list_add_tail(&e->dying, &nss_flow_dying);
		spin_unlock_bh(&nss_flow_dying_lock);
	}
	nss_flow_withdraw(core, e);
	WRITE_ONCE(e->withdrawing, false);
	if (e->pppoe)
		nss_flow_pppoe_put(core, e->pppoe);
	if (!wait)
		call_rcu(&e->rcu, nss_flow_free_rcu);
}

static int nss_flow_replace(struct nss_core *core, struct flow_cls_offload *f)
{
	enum flow_offload_tuple_dir dir = nss_flow_dir_of(f->cookie);
	struct flow_offload *flow = nss_flow_of(f->cookie);
	unsigned long key = (unsigned long)flow;
	struct nss_flow_entry *e;
	struct flow_match_meta meta;
	struct flow_match_basic basic;
	struct flow_rule *rule = flow_cls_offload_flow_rule(f);
	struct nss_flow_dir old;
	u32 fw_err = 0;
	int ret;

	if (!flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_META) ||
	    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_BASIC))
		return nss_flow_reject_at(NSS_FLOW_REJECT_KEY, -EOPNOTSUPP, f, 0);

	e = rhashtable_lookup_fast(&nss_flow_table, &key, nss_flow_ht_params);
	if (!e) {
		/* Only a connection a station or a modem is one end of
		 * belongs here. The switch carries everything else, and a
		 * flow claimed by both would be forwarded twice. Either
		 * direction may be that end, and the offer in hand names only
		 * its own ingress, so the other direction's is read off the
		 * flow.
		 */
		flow_rule_match_meta(rule, &meta);
		if (!nss_flow_is_ours(meta.key->ingress_ifindex) &&
		    !nss_flow_is_ours(flow->tuplehash[!dir].tuple.iifidx)) {
			nss_flow_last_ifindex = meta.key->ingress_ifindex;
			dev_dbg_ratelimited(core->dev,
					    "flow not ours: ingress %d, other %d\n",
					    meta.key->ingress_ifindex,
					    flow->tuplehash[!dir].tuple.iifidx);
			return nss_flow_reject_at(NSS_FLOW_REJECT_NOT_OURS,
						  -EOPNOTSUPP, f,
						  meta.key->ingress_ifindex);
		}

		/* The IPv6 rule carries no address translation. */
		flow_rule_match_basic(rule, &basic);
		if (basic.key->n_proto == htons(ETH_P_IPV6) &&
		    (test_bit(NF_FLOW_SNAT, &flow->flags) ||
		     test_bit(NF_FLOW_DNAT, &flow->flags)))
			return nss_flow_reject_at(NSS_FLOW_REJECT_ACTION,
						  -EOPNOTSUPP, f, 0);

		e = kzalloc(sizeof(*e), GFP_KERNEL);
		if (!e)
			return -ENOMEM;

		e->flow = key;
		e->protocol = basic.key->ip_proto;
		e->v6 = basic.key->n_proto == htons(ETH_P_IPV6);
		e->lastused = jiffies;

		ret = rhashtable_insert_fast(&nss_flow_table, &e->node,
					     nss_flow_ht_params);
		if (ret) {
			kfree(e);
			return ret;
		}
	}

	old = e->dir[dir];
	ret = nss_flow_take_dir(core, e, dir, f);
	if (ret)
		goto drop;

	if (!e->dir[FLOW_OFFLOAD_DIR_ORIGINAL].seen ||
	    !e->dir[FLOW_OFFLOAD_DIR_REPLY].seen)
		return 0;

	/* The connection is only complete now. A refresh of one already
	 * installed asks for nothing new unless the next hop moved, which the
	 * firmware can only be told by a new rule.
	 */
	if (e->installed) {
		if (ether_addr_equal(old.mac, e->dir[dir].mac) &&
		    old.ifnum == e->dir[dir].ifnum)
			return 0;
		nss_flow_withdraw(core, e);
	}

	if (!flow->ct) {
		ret = nss_flow_reject_at(NSS_FLOW_REJECT_NO_CT, -EOPNOTSUPP, f, 0);
		goto drop;
	}

	/* The firmware's last record of a connection can arrive after the
	 * flow table has let go of it, so the entry holds its own reference.
	 */
	if (!e->ct) {
		nf_conntrack_get(&flow->ct->ct_general);
		e->ct = flow->ct;
	}

	ret = nss_flow_pppoe_take(core, e);
	if (ret) {
		nss_flow_reject_at(NSS_FLOW_REJECT_FIRMWARE, ret, f, -ret);
		goto drop;
	}

	ret = e->v6 ? nss_flow_send_v6(core, e, flow->ct, &fw_err) :
		      nss_flow_send_v4(core, e, flow->ct, &fw_err);
	if (ret) {
		/* The firmware's code where it gave one, the transport's
		 * otherwise: a create that never reached it has no other.
		 */
		nss_flow_reject_at(NSS_FLOW_REJECT_FIRMWARE, ret, f,
				   fw_err ? fw_err : -ret);
		goto drop;
	}

	e->installed = true;
	e->lastused = jiffies;
	nss_flow_pushed++;

	return 0;

drop:
	nss_flow_forget(core, e);

	return ret;
}

/**
 * nss_flow_takes - whether the firmware gets a rule for a connection
 * @f: a flowtable offer of one direction of the connection
 *
 * What nss_flow_replace() refuses before the firmware is asked, judged from
 * this one offer: the switch driver steers a direction to the firmware only
 * for a connection it holds a rule for. The other direction pushes the tags
 * this one arrives with, as the kernel builds its offer from this direction's
 * tuple (nf_flow_rule_route_common()). Called under RCU.
 *
 * Return: true if no such refusal applies.
 */
bool nss_flow_takes(struct flow_cls_offload *f)
{
	enum flow_offload_tuple_dir dir = nss_flow_dir_of(f->cookie);
	struct flow_offload *flow = nss_flow_of(f->cookie);
	const struct flow_offload_tuple *t = &flow->tuplehash[dir].tuple;
	int other = flow->tuplehash[!dir].tuple.iifidx;
	struct nss_core *core = READ_ONCE(nss_flow_core);
	struct flow_rule *rule = flow_cls_offload_flow_rule(f);
	struct nss_flow_dir d[FLOW_OFFLOAD_DIR_MAX];
	struct flow_match_basic basic;
	struct nss_flow_why w;
	u32 priority, mtu;
	int i;

	if (!core || !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_BASIC) ||
	    nss_flow_parse_dir(core, &d[dir], &priority, f, &w))
		return false;

	if (!nss_flow_is_ours(d[dir].ifindex) && !nss_flow_is_ours(other))
		return false;

	flow_rule_match_basic(rule, &basic);
	if (basic.key->n_proto == htons(ETH_P_IPV6) &&
	    (test_bit(NF_FLOW_SNAT, &flow->flags) ||
	     test_bit(NF_FLOW_DNAT, &flow->flags)))
		return false;

	d[!dir] = (struct nss_flow_dir){};
	if (nss_flow_ifnum(core, other, &mtu) < 0)
		return false;

	for (i = 0; i < t->encap_num; i++) {
		if (t->in_vlan_ingress & BIT(i))
			continue;

		switch (t->encap[i].proto) {
		case htons(ETH_P_PPP_SES):
			d[!dir].pppoe = true;
			break;
		case htons(ETH_P_8021Q):
			if (d[!dir].vtpid)
				return false;
			d[!dir].vtpid = ETH_P_8021Q;
			break;
		default:
			return false;
		}
	}

	return nss_flow_encap_ok(&d[FLOW_OFFLOAD_DIR_ORIGINAL],
				 &d[FLOW_OFFLOAD_DIR_REPLY]);
}

static int nss_flow_destroy(struct nss_core *core, struct flow_cls_offload *f)
{
	unsigned long key = (unsigned long)nss_flow_of(f->cookie);
	struct nss_flow_entry *e;

	e = rhashtable_lookup_fast(&nss_flow_table, &key, nss_flow_ht_params);
	if (!e)
		return -ENOENT;

	nss_flow_forget(core, e);

	return 0;
}

static bool nss_flow_is_v4(const struct nss_flow_entry *e,
			   const struct nss_ipv4_conn_sync *r)
{
	return !e->v6 && e->t4.protocol == r->protocol &&
	       e->t4.flow_ip == r->flow_ip &&
	       e->t4.flow_ident == r->flow_ident &&
	       e->t4.return_ip == r->return_ip &&
	       e->t4.return_ident == r->return_ident;
}

static bool nss_flow_is_v6(const struct nss_flow_entry *e,
			   const struct nss_ipv6_conn_sync *r)
{
	return e->v6 && e->t6.protocol == r->protocol &&
	       !memcmp(e->t6.flow_ip, r->flow_ip, sizeof(r->flow_ip)) &&
	       e->t6.flow_ident == r->flow_ident &&
	       !memcmp(e->t6.return_ip, r->return_ip, sizeof(r->return_ip)) &&
	       e->t6.return_ident == r->return_ident;
}

/* Add what a record says the firmware forwarded since its previous record
 * to the connection's counters. A rule's flow end is where the original
 * direction comes from and its return end the reply, so what the firmware
 * received from each end is that direction's traffic.
 */
static void nss_flow_credit(const struct nss_flow_entry *e, u32 flow_pkts,
			    u32 flow_bytes, u32 return_pkts, u32 return_bytes)
{
	if (!e->ct)
		return;

	if (flow_pkts)
		nf_ct_acct_add(e->ct, IP_CT_DIR_ORIGINAL, flow_pkts, flow_bytes);
	if (return_pkts)
		nf_ct_acct_add(e->ct, IP_CT_DIR_REPLY, return_pkts,
			       return_bytes);
}

/* A record from the firmware's sweep marks its connection recently used if
 * any of its four counters moved since the previous sweep, and gone if the
 * firmware flushed or evicted it, so that no destroy follows for it.
 */
static void nss_flow_sync_mark_v4(const struct nss_ipv4_conn_sync *r)
{
	struct rhashtable_iter iter;
	struct nss_flow_entry *e;

	bool gone = r->reason == NSS_IPV4_RULE_SYNC_REASON_FLUSH ||
		    r->reason == NSS_IPV4_RULE_SYNC_REASON_EVICT;

	if (!gone && !(r->flow_rx_packet_count | r->flow_tx_packet_count |
		       r->return_rx_packet_count | r->return_tx_packet_count))
		return;

	rhashtable_walk_enter(&nss_flow_table, &iter);
	rhashtable_walk_start(&iter);
	while ((e = rhashtable_walk_next(&iter)) != NULL) {
		if (IS_ERR(e))
			continue;
		if (!e->installed || !nss_flow_is_v4(e, r))
			continue;
		/* The receive poll may report it gone at the same time. */
		if (gone && !xchg(&e->installed, false))
			break;
		e->lastused = jiffies;
		e->cnt[0] += r->flow_rx_packet_count;
		e->cnt[1] += r->flow_tx_packet_count;
		e->cnt[2] += r->return_rx_packet_count;
		e->cnt[3] += r->return_tx_packet_count;
		nss_flow_credit(e, r->flow_rx_packet_count, r->flow_rx_byte_count,
				r->return_rx_packet_count,
				r->return_rx_byte_count);
		break;
	}
	rhashtable_walk_stop(&iter);
	rhashtable_walk_exit(&iter);
}

static void nss_flow_sync_mark_v6(const struct nss_ipv6_conn_sync *r)
{
	struct rhashtable_iter iter;
	struct nss_flow_entry *e;

	bool gone = r->reason == NSS_IPV6_RULE_SYNC_REASON_FLUSH ||
		    r->reason == NSS_IPV6_RULE_SYNC_REASON_EVICT;

	if (!gone && !(r->flow_rx_packet_count | r->flow_tx_packet_count |
		       r->return_rx_packet_count | r->return_tx_packet_count))
		return;

	rhashtable_walk_enter(&nss_flow_table, &iter);
	rhashtable_walk_start(&iter);
	while ((e = rhashtable_walk_next(&iter)) != NULL) {
		if (IS_ERR(e))
			continue;
		if (!e->installed || !nss_flow_is_v6(e, r))
			continue;
		if (gone && !xchg(&e->installed, false))
			break;
		e->lastused = jiffies;
		e->cnt[0] += r->flow_rx_packet_count;
		e->cnt[1] += r->flow_tx_packet_count;
		e->cnt[2] += r->return_rx_packet_count;
		e->cnt[3] += r->return_tx_packet_count;
		nss_flow_credit(e, r->flow_rx_packet_count, r->flow_rx_byte_count,
				r->return_rx_packet_count,
				r->return_rx_byte_count);
		break;
	}
	rhashtable_walk_stop(&iter);
	rhashtable_walk_exit(&iter);
}

/* The firmware drops a connection on its own, flushed or evicted, and says so
 * with a sync carrying the reason. Its rule is gone: a destroy for it is
 * refused, and the flow table's next refresh has to push it again. From the
 * receive poll, so the table is read under RCU without a walker.
 *
 * The sync also carries what the connection moved since its last record,
 * and for a short transfer that can be all of it: the firmware flushes a
 * TCP connection at its FIN, before any sweep came round to it, and the
 * flow table asks nothing of a flow it is closing.
 */
void nss_flow_notify(const struct nss_cmn_msg *ncm, u32 len)
{
	u32 iface = NSS_INTERFACE_NUM_GET(ncm->interface);
	const struct nss_ipv4_msg *m4;
	const struct nss_ipv6_msg *m6;
	const struct bucket_table *tbl;
	struct nss_flow_entry *e;
	struct rhash_head *pos;
	u32 fp, fb, rp, rb;	/* received from the flow and the return end */
	u32 i, reason;

	m4 = container_of_const(ncm, struct nss_ipv4_msg, cm);
	m6 = container_of_const(ncm, struct nss_ipv6_msg, cm);
	if (nss_flow_node_sync(iface, ncm, len))
		return;

	if (iface == NSS_INTERFACE_IPV4) {
		if (ncm->type != NSS_IPV4_RX_CONN_STATS_SYNC_MSG ||
		    len < offsetofend(struct nss_ipv4_msg, msg.conn_stats))
			return;
		reason = m4->msg.conn_stats.reason;
		if (reason != NSS_IPV4_RULE_SYNC_REASON_FLUSH &&
		    reason != NSS_IPV4_RULE_SYNC_REASON_EVICT &&
		    reason != NSS_IPV4_RULE_SYNC_REASON_DESTROY)
			return;
		fp = m4->msg.conn_stats.flow_rx_packet_count;
		fb = m4->msg.conn_stats.flow_rx_byte_count;
		rp = m4->msg.conn_stats.return_rx_packet_count;
		rb = m4->msg.conn_stats.return_rx_byte_count;
	} else if (iface == NSS_INTERFACE_IPV6) {
		if (ncm->type != NSS_IPV6_RX_CONN_STATS_SYNC_MSG ||
		    len < offsetofend(struct nss_ipv6_msg, msg.conn_stats))
			return;
		/* The same values as IPv4's. */
		reason = m6->msg.conn_stats.reason;
		if (reason != NSS_IPV6_RULE_SYNC_REASON_FLUSH &&
		    reason != NSS_IPV6_RULE_SYNC_REASON_EVICT &&
		    reason != NSS_IPV6_RULE_SYNC_REASON_DESTROY)
			return;
		fp = m6->msg.conn_stats.flow_rx_packet_count;
		fb = m6->msg.conn_stats.flow_rx_byte_count;
		rp = m6->msg.conn_stats.return_rx_packet_count;
		rb = m6->msg.conn_stats.return_rx_byte_count;
	} else {
		return;
	}

	/* The last record of a rule the host destroyed: its entry is dying,
	 * or, when the destroy replaced the rule of a live connection, back
	 * in the table under the same tuple and installed again.
	 */
	if (reason == NSS_IPV4_RULE_SYNC_REASON_DESTROY) {
		struct nss_flow_entry *found = NULL;

		spin_lock(&nss_flow_dying_lock);
		list_for_each_entry(e, &nss_flow_dying, dying)
			if (iface == NSS_INTERFACE_IPV4 ?
			    nss_flow_is_v4(e, &m4->msg.conn_stats) :
			    nss_flow_is_v6(e, &m6->msg.conn_stats)) {
				list_del(&e->dying);
				found = e;
				break;
			}
		spin_unlock(&nss_flow_dying_lock);

		if (found) {
			if (READ_ONCE(found->withdrawing))
				nss_flow_destroy_early++;
			else
				nss_flow_destroy_late++;
			nss_flow_credit(found, fp, fb, rp, rb);
			call_rcu(&found->rcu, nss_flow_free_rcu);
			return;
		}
	}

	rcu_read_lock();
	for (tbl = rht_dereference_rcu(nss_flow_table.tbl, &nss_flow_table);
	     tbl; tbl = rht_dereference_rcu(tbl->future_tbl, &nss_flow_table))
		for (i = 0; i < tbl->size; i++)
			rht_for_each_entry_rcu(e, pos, tbl, i, node) {
				if (iface == NSS_INTERFACE_IPV4 ?
				    !nss_flow_is_v4(e, &m4->msg.conn_stats) :
				    !nss_flow_is_v6(e, &m6->msg.conn_stats))
					continue;
				/* Once: a sweep may see it go at the same
				 * time. A destroyed rule's record is for a
				 * connection whose new rule is in place.
				 */
				if (reason == NSS_IPV4_RULE_SYNC_REASON_DESTROY)
					nss_flow_credit(e, fp, fb, rp, rb);
				else if (xchg(&e->installed, false))
					nss_flow_credit(e, fp, fb, rp, rb);
			}
	rcu_read_unlock();
}

/* Sweep the firmware's connection table for what moved.
 *
 * The request names a start index and how much room the answer has; the
 * answer carries as many per-connection records as fit and the index to ask
 * from next, zero once the table has wrapped. One answer covers a stretch of
 * the table, not all of it, so each sweep resumes where the last one stopped
 * and the whole table comes round every few sweeps. After the first sweep the
 * per-connection sync messages stop arriving on their own, which otherwise
 * cost one message every couple of milliseconds per connection.
 */
static void nss_flow_sweep_v4(struct nss_core *core)
{
	struct nss_ipv4_msg *m __free(kfree) =
		kzalloc(NSS_EMPTY_BUFFER_SIZE, GFP_KERNEL);
	struct nss_ipv4_conn_sync_many_msg *s;
	static u16 index;
	int rounds = 8;
	int i;

	if (!m)
		return;
	s = &m->msg.conn_stats_many;

	do {
		memset(m, 0, sizeof(m->cm) + sizeof(*s));
		m->cm.interface = NSS_INTERFACE_IPV4;
		m->cm.type = NSS_IPV4_TX_CONN_STATS_SYNC_MANY_MSG;
		s->index = index;
		s->size = NSS_EMPTY_BUFFER_SIZE;
		if (nss_msg_transact(core, m,
				     offsetof(struct nss_ipv4_msg, msg) + sizeof(*s),
				     NSS_EMPTY_BUFFER_SIZE))
			return;
		/* The count is the firmware's; the room is not. */
		for (i = 0; i < s->count &&
		     offsetof(struct nss_ipv4_msg, msg) + sizeof(*s) +
		     (i + 1) * sizeof(s->conn_sync[0]) <= NSS_EMPTY_BUFFER_SIZE;
		     i++)
			nss_flow_sync_mark_v4(&s->conn_sync[i]);
		index = s->next;
	} while (index && --rounds);
}

static void nss_flow_sweep_v6(struct nss_core *core)
{
	struct nss_ipv6_msg *m __free(kfree) =
		kzalloc(NSS_EMPTY_BUFFER_SIZE, GFP_KERNEL);
	struct nss_ipv6_conn_sync_many_msg *s;
	static u16 index;
	int rounds = 8;
	int i;

	if (!m)
		return;
	s = &m->msg.conn_stats_many;

	do {
		memset(m, 0, sizeof(m->cm) + sizeof(*s));
		m->cm.interface = NSS_INTERFACE_IPV6;
		m->cm.type = NSS_IPV6_TX_CONN_STATS_SYNC_MANY_MSG;
		s->index = index;
		s->size = NSS_EMPTY_BUFFER_SIZE;
		if (nss_msg_transact(core, m,
				     offsetof(struct nss_ipv6_msg, msg) + sizeof(*s),
				     NSS_EMPTY_BUFFER_SIZE))
			return;
		for (i = 0; i < s->count &&
		     offsetof(struct nss_ipv6_msg, msg) + sizeof(*s) +
		     (i + 1) * sizeof(s->conn_sync[0]) <= NSS_EMPTY_BUFFER_SIZE;
		     i++)
			nss_flow_sync_mark_v6(&s->conn_sync[i]);
		index = s->next;
	} while (index && --rounds);
}

/* What the kernel asks in place of seeing the packets.
 *
 * A connection the firmware carries stops reaching conntrack, so the kernel
 * would age it out on its own schedule unless something says it is still
 * alive. The kernel asks per flow but the firmware answers per table, so one
 * sweep a second serves every flow's answer.
 */
static unsigned long nss_flow_swept;

static void nss_flow_sweep(struct nss_core *core)
{
	nss_flow_dying_reap(false);
	if (time_after(jiffies, nss_flow_swept + HZ)) {
		nss_flow_swept = jiffies;
		nss_flow_sweep_v4(core);
		nss_flow_sweep_v6(core);
	}
}

static int nss_flow_stats(struct nss_core *core, struct flow_cls_offload *f)
{
	unsigned long key = (unsigned long)nss_flow_of(f->cookie);
	struct nss_flow_entry *e;

	e = rhashtable_lookup_fast(&nss_flow_table, &key, nss_flow_ht_params);
	if (!e || !e->installed)
		return -ENOENT;

	nss_flow_sweep(core);

	flow_stats_update(&f->stats, 0, 0, 0, e->lastused,
			  FLOW_ACTION_HW_STATS_DELAYED);

	return 0;
}

static int nss_flow_block_cb(enum tc_setup_type type, void *type_data,
			     void *cb_priv)
{
	struct flow_cls_offload *f = type_data;
	struct nss_core *core;

	if (type != TC_SETUP_CLSFLOWER)
		return -EOPNOTSUPP;

	guard(mutex)(&nss_flow_lock);

	core = nss_flow_core;
	if (!core || !core->running)
		return -EOPNOTSUPP;

	switch (f->command) {
	case FLOW_CLS_REPLACE:
		return nss_flow_replace(core, f);
	case FLOW_CLS_DESTROY:
		return nss_flow_destroy(core, f);
	case FLOW_CLS_STATS:
		return nss_flow_stats(core, f);
	default:
		return -EOPNOTSUPP;
	}
}

/* Withdraw every routed rule through @dev. The flow table lets go of a
 * device's block before it destroys the connections it offloaded, so those
 * destroys reach no block; the live connections are offered again. A halted
 * core holds no rules, and its halt flushes the table.
 */
void nss_flow_withdraw_dev(const struct net_device *dev)
{
	struct rhashtable_iter iter;
	struct nss_flow_entry *e;

	guard(mutex)(&nss_flow_lock);

	if (!nss_flow_core || !nss_flow_core->running)
		return;

	/* The withdrawal sleeps and a walk resumed after a removal may skip
	 * entries, so each one starts the walk again.
	 */
	do {
		rhashtable_walk_enter(&nss_flow_table, &iter);
		rhashtable_walk_start(&iter);
		while ((e = rhashtable_walk_next(&iter)) != NULL)
			if (!IS_ERR(e) && !e->bridged &&
			    (e->dir[0].ifindex == dev->ifindex ||
			     e->dir[1].ifindex == dev->ifindex))
				break;
		rhashtable_walk_stop(&iter);
		rhashtable_walk_exit(&iter);
		if (e)
			nss_flow_forget(nss_flow_core, e);
	} while (e);
}

/* Take the flow table's block on @dev. A wireless device's driver forwards
 * the offer from its own traffic-control entry point; a raw-IP device has
 * none, and the offer arrives through the indirect callback with @cleanup.
 */
static int nss_flow_block(struct net_device *dev, struct flow_block_offload *f,
			  struct Qdisc *sch, void *data,
			  void (*cleanup)(struct flow_block_cb *block_cb))
{
	struct flow_block_cb *block_cb;

	if (f->binder_type != FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS)
		return -EOPNOTSUPP;

	f->driver_block_list = &nss_flow_blocks;

	switch (f->command) {
	case FLOW_BLOCK_BIND:
		block_cb = flow_block_cb_lookup(f->block, nss_flow_block_cb,
						dev);
		if (block_cb) {
			flow_block_cb_incref(block_cb);
			return 0;
		}

		if (cleanup)
			block_cb = flow_indr_block_cb_alloc(nss_flow_block_cb,
							    dev, dev, NULL, f,
							    dev, sch, data,
							    &nss_flow_blocks,
							    cleanup);
		else
			block_cb = flow_block_cb_alloc(nss_flow_block_cb, dev,
						       dev, NULL);
		if (IS_ERR(block_cb))
			return PTR_ERR(block_cb);

		flow_block_cb_incref(block_cb);
		flow_block_cb_add(block_cb, f);
		list_add_tail(&block_cb->driver_list, &nss_flow_blocks);
		nss_flow_bound++;
		return 0;
	case FLOW_BLOCK_UNBIND:
		block_cb = flow_block_cb_lookup(f->block, nss_flow_block_cb,
						dev);
		if (!block_cb)
			return -ENOENT;

		if (!flow_block_cb_decref(block_cb)) {
			nss_flow_withdraw_dev(dev);
			if (cleanup)
				flow_indr_block_cb_remove(block_cb, f);
			else
				flow_block_cb_remove(block_cb, f);
			list_del(&block_cb->driver_list);
			nss_flow_bound--;
		}
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

int nss_flow_setup_block(struct net_device *dev, struct flow_block_offload *f)
{
	return nss_flow_block(dev, f, NULL, NULL, NULL);
}
EXPORT_SYMBOL_GPL(nss_flow_setup_block);

/* Every raw-IP device is taken, paired or not: a core restart unpairs it for
 * a while, and whether the firmware reaches it is decided per connection.
 */
static int nss_flow_indr_cb(struct net_device *dev, struct Qdisc *sch,
			    void *cb_priv, enum tc_setup_type type,
			    void *type_data, void *data,
			    void (*cleanup)(struct flow_block_cb *block_cb))
{
	if (!dev || type != TC_SETUP_FT || dev->type != ARPHRD_RAWIP)
		return -EOPNOTSUPP;

	return nss_flow_block(dev, type_data, sch, data, cleanup);
}

/* A bridged connection, keyed by its conntrack entry: nothing in it is
 * translated and the frames keep their addresses.
 */
int nss_flow_br_add(struct nf_conn *ct, const struct nss_flow_br_dir *dir,
		    u32 priority)
{
	struct nss_flow_entry *e;
	u32 fw_err = 0;
	int d, ret;

	guard(mutex)(&nss_flow_lock);

	if (!nss_flow_core || !nss_flow_core->running)
		return -ENODEV;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return -ENOMEM;

	e->flow = (unsigned long)ct;
	e->bridged = true;
	e->protocol = nf_ct_protonum(ct);
	e->v6 = nf_ct_l3num(ct) == NFPROTO_IPV6;
	e->priority = priority;
	for (d = 0; d < FLOW_OFFLOAD_DIR_MAX; d++) {
		e->dir[d].ifnum = dir[d].ifnum;
		e->dir[d].mtu = dir[d].mtu;
		ether_addr_copy(e->dir[d].mac, dir[d].dmac);
		e->dir[d].seen = true;
		/* A side's tag is what the other direction pushes. */
		e->dir[!d].vid = dir[d].vid;
		e->dir[!d].vtpid = dir[d].vtpid;
	}

	ret = rhashtable_insert_fast(&nss_flow_table, &e->node,
				     nss_flow_ht_params);
	if (ret) {
		kfree(e);
		return ret;
	}

	/* The bridge lets go of the connection once the rule is gone, and
	 * the firmware's last record of it can come later.
	 */
	nf_conntrack_get(&ct->ct_general);
	e->ct = ct;

	if (e->protocol == IPPROTO_TCP) {
		spin_lock_bh(&ct->lock);
		ct->proto.tcp.seen[0].flags |= IP_CT_TCP_FLAG_BE_LIBERAL;
		ct->proto.tcp.seen[1].flags |= IP_CT_TCP_FLAG_BE_LIBERAL;
		spin_unlock_bh(&ct->lock);
	}

	ret = e->v6 ? nss_flow_send_v6(nss_flow_core, e, ct, &fw_err) :
		      nss_flow_send_v4(nss_flow_core, e, ct, &fw_err);
	if (ret) {
		nss_flow_forget(nss_flow_core, e);
		return ret;
	}

	e->installed = true;
	e->lastused = jiffies;

	return 0;
}

void nss_flow_br_del(const struct nf_conn *ct)
{
	unsigned long key = (unsigned long)ct;
	struct nss_flow_entry *e;

	guard(mutex)(&nss_flow_lock);

	e = rhashtable_lookup_fast(&nss_flow_table, &key, nss_flow_ht_params);
	if (e && nss_flow_core)
		nss_flow_forget(nss_flow_core, e);
}

/* When the firmware last reported traffic on a bridged connection, or 0
 * when it holds no rule for it.
 */
unsigned long nss_flow_br_used(const struct nf_conn *ct)
{
	unsigned long key = (unsigned long)ct;
	struct nss_flow_entry *e;

	guard(mutex)(&nss_flow_lock);

	if (!nss_flow_core || !nss_flow_core->running)
		return 0;

	nss_flow_sweep(nss_flow_core);
	e = rhashtable_lookup_fast(&nss_flow_table, &key, nss_flow_ht_params);

	return e && e->installed ? e->lastused : 0;
}

void nss_flow_print(struct seq_file *s)
{
	struct rhashtable_iter iter;
	struct nss_flow_entry *e;
	struct nss_flow_node *nd;
	int i;

	seq_printf(s, "bound %u pushed %u last-ifindex %d\n",
		   nss_flow_bound, nss_flow_pushed, nss_flow_last_ifindex);
	seq_printf(s, "destroy records early %u late %u lost %u\n",
		   nss_flow_destroy_early, nss_flow_destroy_late,
		   nss_flow_destroy_lost);
	seq_puts(s, "rejected");
	for (i = 0; i < NSS_FLOW_REJECT_MAX; i++)
		seq_printf(s, " %s %u", nss_flow_reject_name[i],
			   nss_flow_reject[i]);
	seq_putc(s, '\n');

	for (nd = nss_flow_nodes; nd < nss_flow_nodes + ARRAY_SIZE(nss_flow_nodes); nd++) {
		seq_printf(s, "node %s rx %u tx %u drop %u/%u/%u/%u exceptions",
			   nd->name, nd->stats.rx_packets, nd->stats.tx_packets,
			   nd->stats.rx_dropped[0], nd->stats.rx_dropped[1],
			   nd->stats.rx_dropped[2], nd->stats.rx_dropped[3]);
		for (i = 0; i < nd->n; i++)
			if (nd->excep[i])
				seq_printf(s, " %d:%u", i, nd->excep[i]);
		seq_putc(s, '\n');
	}

	for (i = 0; i < ARRAY_SIZE(nss_flow_rej) && i < nss_flow_rej_seen; i++) {
		const struct nss_flow_reject_rec *r = &nss_flow_rej[i];

		seq_printf(s, "reject %s dir %u proto %u ",
			   nss_flow_reject_name[r->why], r->dir, r->proto);
		if (r->l3proto == NFPROTO_IPV6)
			seq_printf(s, "[%pI6c]:%u -> [%pI6c]:%u",
				   &r->sip.in6, ntohs(r->sport),
				   &r->dip.in6, ntohs(r->dport));
		else
			seq_printf(s, "%pI4:%u -> %pI4:%u",
				   &r->sip.in, ntohs(r->sport),
				   &r->dip.in, ntohs(r->dport));
		seq_printf(s, " detail %u\n", r->detail);
	}

	rhashtable_walk_enter(&nss_flow_table, &iter);
	rhashtable_walk_start(&iter);
	while ((e = rhashtable_walk_next(&iter)) != NULL) {
		if (IS_ERR(e))
			continue;
		seq_printf(s, "proto %u %s%s if %d/%d prio %u installed %d age %ums fw flow rx %llu tx %llu return rx %llu tx %llu\n",
			   e->protocol, e->v6 ? "v6" : "v4",
			   e->bridged ? " bridged" : "",
			   e->dir[FLOW_OFFLOAD_DIR_ORIGINAL].ifnum,
			   e->dir[FLOW_OFFLOAD_DIR_REPLY].ifnum,
			   e->priority, e->installed,
			   jiffies_to_msecs(jiffies - e->lastused),
			   e->cnt[0], e->cnt[1], e->cnt[2], e->cnt[3]);
	}
	rhashtable_walk_stop(&iter);
	rhashtable_walk_exit(&iter);
}

/* Halting a core takes every rule it held with it, so the entries only
 * mislead after that; the withdrawals they would send have nowhere to go.
 */
void nss_flow_flush(void)
{
	struct rhashtable_iter iter;
	struct nss_flow_entry *e;

	guard(mutex)(&nss_flow_lock);

	rhashtable_walk_enter(&nss_flow_table, &iter);
	rhashtable_walk_start(&iter);
	while ((e = rhashtable_walk_next(&iter)) != NULL) {
		if (IS_ERR(e))
			continue;
		rhashtable_remove_fast(&nss_flow_table, &e->node,
				       nss_flow_ht_params);
		call_rcu(&e->rcu, nss_flow_free_rcu);
	}
	rhashtable_walk_stop(&iter);
	rhashtable_walk_exit(&iter);
	/* A halted core sends no record for the rules it held. */
	nss_flow_dying_reap(true);

	memset(nss_flow_pppoe_tbl, 0, sizeof(nss_flow_pppoe_tbl));
}

int nss_flow_init(void)
{
	int ret;

	ret = rhashtable_init(&nss_flow_table, &nss_flow_ht_params);
	if (ret)
		return ret;

	ret = flow_indr_dev_register(nss_flow_indr_cb, &nss_flow_blocks);
	if (ret) {
		rhashtable_destroy(&nss_flow_table);
		return ret;
	}

	nss_flow_ready = true;

	return 0;
}

static void nss_flow_free(void *ptr, void *arg)
{
	struct nss_flow_entry *e = ptr;

	if (e->ct)
		nf_ct_put(e->ct);
	kfree(e);
}

void nss_flow_exit(void)
{
	if (!nss_flow_ready)
		return;

	flow_indr_dev_unregister(nss_flow_indr_cb, &nss_flow_blocks, NULL);
	rhashtable_free_and_destroy(&nss_flow_table, nss_flow_free, NULL);
	nss_flow_dying_reap(true);
	/* The entries already forgotten are freed from callbacks in here. */
	rcu_barrier();
	nss_flow_ready = false;
}
