// app.js — chamadas fetch para apagar posts e comentários.
// credentials: "include" envia o cookie HTTP-only id_token automaticamente
// para que get_current_user no backend consiga autenticar a requisição.

async function apagarPost(postId) {
  if (!confirm("Apagar este post e todos os seus comentários?")) return;
  const resp = await fetch(`/posts/${postId}`, {
    method: "DELETE",
    credentials: "include",
  });
  if (resp.ok) {
    window.location.href = "/";
  } else if (resp.status === 401) {
    window.location.href = "/login";
  } else {
    const body = await resp.json().catch(() => ({}));
    alert(body.detail || "Erro ao apagar o post.");
  }
}

async function apagarComentario(comentarioId) {
  if (!confirm("Apagar este comentário?")) return;
  const resp = await fetch(`/comentarios/${comentarioId}`, {
    method: "DELETE",
    credentials: "include",
  });
  if (resp.ok) {
    window.location.reload();
  } else if (resp.status === 401) {
    window.location.href = "/login";
  } else {
    const body = await resp.json().catch(() => ({}));
    alert(body.detail || "Erro ao apagar o comentário.");
  }
}
