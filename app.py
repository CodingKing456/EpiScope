    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Title", "Published", "Country", "Description", "Source", "Source URL", "Feed Available"])
    for alert in alerts:
        writer.writerow([
            alert.get("title", ""), alert.get("published", ""),
            alert.get("country") or "Not confidently identified",
            alert.get("description", ""), alert.get("source", "WHO"),
            alert.get("url", ""), "yes" if available else "no"
        ])
    content = "\ufeff" + output.getvalue()
    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=episcope-who-publications.csv"}
    )


@app.delete("/account")
def delete_account(
    authorization: Optional[str] = Header(default=None)
):
    user = get_user(authorization)

    with connect() as db:
        db.execute(
            "DELETE FROM users WHERE id = ?",
            (user["id"],)
        )

    return {"message": "Account deleted"}
