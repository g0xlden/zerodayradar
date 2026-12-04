import json
import os

from news import news_candidates
from news_cover import write_cover


def preview(settings, day, directory):
    models = {}

    def record_model(draft, provider, model):
        models[draft.slug] = dict(provider=provider, model=model)

    drafts, warnings = news_candidates(settings, day, set(), 3, on_model=record_model)
    directory.mkdir(parents=True, exist_ok=True)
    report = ["# Vista previa de noticias"]
    report.extend(warnings)
    for draft in drafts:
        markdown = draft.markdown(day, settings)
        write_cover(draft, directory)
        (directory / f"{draft.slug}.md").write_text(markdown, encoding="utf-8")
        entry = models[draft.slug]
        count = len(draft.body.split("\n\n"))
        report.append(f"## {draft.title}\n\n"
                      f"Modelo: {entry['provider']} / {entry['model']} · Párrafos: {count}\n\n"
                      f"```markdown\n{markdown}```")
    (directory / "models.json").write_text(json.dumps(models, indent=2) + "\n", encoding="utf-8")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as output:
            output.write("\n\n".join(report) + "\n")
    print(f"News preview: {len(drafts)} draft(s)")
    return int(not drafts)
