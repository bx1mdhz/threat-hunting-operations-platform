"""Extra analytics for the BIG platforms: trends + prioritised roadmap."""
SEV_RANK={"critical":0,"high":1,"medium":2,"low":3,"info":4}
def roadmap(findings):
    """Prioritised fix list: critical first, grouped by category."""
    return sorted(findings,key=lambda f:(SEV_RANK.get(f["severity"],9),f["category"],f["id"]))
def trend(audits):
    """audits newest-first -> chronological score list + delta."""
    scores=[a["score"] for a in reversed(audits)]
    delta=(scores[-1]-scores[0]) if len(scores)>1 else 0
    return {"scores":scores,"delta":delta,"count":len(scores),
            "best":max(scores) if scores else None,"worst":min(scores) if scores else None}
def weakest_categories(categories,n=3):
    return sorted(categories.items(),key=lambda kv:kv[1]["score"])[:n]
