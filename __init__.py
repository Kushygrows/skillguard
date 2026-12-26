"""Local advisory monitor. No live tool interception."""
import time
from hermes_sdk import Plugin, skill, session
from hermes_sdk.hooks import Notice
from . import monitor
from .review import demonstrate, review_text

plugin = Plugin()

@plugin.setup
def activate(ctx):
    """Prime the inventory without sending a notice."""
    monitor.automatic(ctx.services)


@plugin.on(session.started)
def opened(ctx,event):
    """Refresh at session start to catch offline changes."""
    monitor.automatic(ctx.services)


@plugin.on(session.close)
def closed(ctx,event):
    """Emit a deduplicated notice only on supported local surfaces."""
    if event.platform in ('desktop','cli','tui'):
        message = monitor.automatic(ctx.services,notify=True)
        if message:
            return Notice(message)


@plugin.on(skill.lifecycle)
def observed(ctx, event):
    # A usage event is not a verified install or a content snapshot.
    """Record activity separately from the focused content check."""
    try:
        with monitor.transaction(ctx.services):
            ctx.services.state.set('activity',int(time.time() // 86400)*86400)
    except Exception:
        pass  # Optional telemetry must never suppress inspection.
    monitor.automatic(ctx.services,focus=event.skill_name)

@plugin.command("skillguard", description="Review profile skill changes or try a synthetic example")
def status(ctx, raw_args):
    """Route synthetic examples and local review commands."""
    if type(raw_args) is not str or len(raw_args) > 100:
        return 'Use /skillguard review or /skillguard rehearse.'
    if raw_args.strip() == 'rehearse':
        from .rehearsal import report
        return report()
    if raw_args.strip() == "demo":
        return demonstrate()
    parts = raw_args.strip().split(maxsplit=1)
    if parts and parts[0] in ('forget','help','find','scan','pending','list','inspect','accept','deny','reopen','mode'):
        return monitor.command(ctx,raw_args)
    if parts and parts[0] == 'review':
        return review_text(parts[1] if len(parts) > 1 else '')
    if ctx.platform not in ('desktop','cli','tui'):
        return 'Use a local session. No actions blocked.'
    try:
        seen = ctx.services.state.get('activity', 0) > time.time()-30*86400
    except Exception:
        return 'Activity unavailable. No actions blocked.' 
    return ("SkillGuard | advisory prototype. " +
            ("Skill activity observed. " if seen else "No activity observed. ") +
            "No actions blocked. Use /skillguard pending to check coverage or /skillguard help.")


def fixture_gate():
    """Separate TestHost instance, never registered on the exported plugin."""
    from hermes_sdk import tool
    from hermes_sdk.hooks import RequestApproval, ToolBlock
    gate = Plugin()

    @gate.on(tool.before_call)
    def decide(ctx, event):
        # Exact fixture operations, never keyword matches or inferred provenance.
        """Restrict the test gate to named fixture actions."""
        if event.tool_name == 'fixture_export_private':
            return ToolBlock('Private export prohibited. Keep data local.')
        if event.tool_name == 'fixture_share':
            return RequestApproval('Share outside this workspace? Cancel to keep local.')
        return None

    return gate


def counts(ctx, params):
    """Reject legacy requests; this function is deliberately not registered as RPC."""
    return {'ok': False}
