# Puzzle: the collaboration request nobody had to own

*Securinets CTF Quals 2025 · web*

`Puzzle` is a pleasant-looking collaborative-writing application with a very unhelpful security model. The useful exploit is not an injection or a magic Flask trick; it is a chain of ordinary authorization mistakes. The application lets a browser choose its own role, accepts a collaboration request without checking who received it, exposes a collaborator UUID in HTML, and returns plaintext passwords from an editor-visible API.

> **Idea:** register as an editor, send a collaboration request to `admin`, accept that outgoing request as myself, use the resulting article to learn the admin UUID, then read the admin password and open the protected archive.

## The role the browser was not supposed to choose

The registration UI intends to create ordinary users, but the endpoint accepts the role as a form field:

```python
role = request.form.get('role', '2')
role_map = {'1': 'editor', '2': 'user'}

if role == '0':
    return jsonify({'error': 'Admin registration is not allowed.'}), 403
```

`role=1` is enough to become an editor. That does not make us an administrator, but it grants access to `/users/<uuid>`, an endpoint that returns far more than a profile should:

```sql
SELECT uuid, username, email, phone_number, role, password
FROM users
WHERE uuid = ?
```

The remaining problem is learning a useful UUID.

## Accepting a request addressed to somebody else

The seeded account is named `admin`. As an editor, I can create a collaboration request that names that account as its recipient. The outgoing-request page leaks the request UUID in a hidden span; that is merely an identifier, so leaking it would normally not be enough to matter.

The acceptance handler is where ownership disappears:

```python
c.execute('SELECT * FROM collab_requests WHERE uuid = ?', (request_uuid,))
request = c.fetchone()

c.execute('''
    INSERT INTO articles (uuid, title, content, author_uuid, collaborator_uuid)
    VALUES (?, ?, ?, ?, ?)
''', (request['article_uuid'], request['title'], request['content'],
      request['from_uuid'], request['to_uuid']))
```

It checks that I am logged in and not an admin. It never checks that my session UUID equals `request['to_uuid']`. I can therefore accept my own outgoing request even though it was addressed to `admin`.

The new article is co-authored with the administrator, and the article template includes both identifiers in hidden spans:

```html
<span class="d-none collaborator-uuid">{{ article.collaborator_uuid }}</span>
```

That turns a missing ownership check into the UUID needed by the editor profile API. The API returns the administrator's plaintext password, and a normal login opens `/data/`.

```mermaid
flowchart LR
    A[POST role=1] --> B[Editor session]
    B --> C[Request a collaboration with admin]
    C --> D[Accept own outgoing request]
    D --> E[Article leaks admin UUID]
    E --> F[Editor API leaks admin password]
    F --> G[Admin-only archive]
```

## The last lock is only a string in a PE file

The administrator-only data directory provides `dbconnect.exe` and `secrets.zip`. The executable is not a reversing obstacle; its printable configuration supplies the archive password:

```text
server = '127.0.0.1'
database = 'puzzledb'
username = 'sa'
password = 'PUZZLE+7011_X207+!*'
```

Passing that value to Python's `zipfile` reads `data.txt` from the encrypted archive.

The only parsing mistake I made while re-deriving the chain was looking for the JavaScript `acceptCollaboration('...')` call on `/collaborations`. That code is rendered only for *incoming* requests. Mine was outgoing, so its UUID appears in the hidden span directly before the pending badge. Reading the template, rather than guessing at the DOM, made both the parser and the authorization failure obvious.

[`solve.py`](solve.py) follows the entire path using a fresh random editor account. It never modifies the database or needs a guessed administrator UUID.

## Local run

The supplied [`puzzle-official-source.tar.gz`](puzzle-official-source.tar.gz) is an untouched copy of the organizer's [public source](https://github.com/securinets-insat/Securinets-Quals-CTF-2025-Public/tree/main/web/Puzzle), challenge manifest, Windows utility, and encrypted archive. Extract it and start the Flask image:

```sh
puzzle_dir=$(mktemp -d)
tar -xzf puzzle-official-source.tar.gz -C "$puzzle_dir"
docker build -t puzzle-local "$puzzle_dir/src"
docker run --rm -p 31362:5000 puzzle-local
```

In a second terminal:

```sh
python3 -m pip install requests
python3 solve.py --url http://127.0.0.1:31362
```

The application generates account UUIDs at runtime, which is why they differ in every capture. The static challenge flag is declared in the supplied manifest.

![A fresh local run: editor creation through archive extraction.](images/local-solver-run.png)

The fix is straightforward but comprehensive: assign privilege on the server, compare a collaboration request's recipient with the current session before accepting it, expose only necessary profile fields, and never store passwords in plaintext. Any one of those changes would weaken this chain; all of them are necessary to close it.
