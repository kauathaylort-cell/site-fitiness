/* Portal Saúde & Bem-Estar — interações globais */
(() => {
  "use strict";

  const menuBotao = document.querySelector("[data-menu-toggle]");
  const menu = document.querySelector("#menu");

  // Menu responsivo para celulares
  if (menuBotao && menu) {
    menuBotao.addEventListener("click", () => {
      const aberto = menu.classList.toggle("aberto");
      menuBotao.setAttribute("aria-expanded", String(aberto));
      menuBotao.setAttribute("aria-label", aberto ? "Fechar menu" : "Abrir menu");
    });

    menu.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => {
        menu.classList.remove("aberto");
        menuBotao.setAttribute("aria-expanded", "false");
      });
    });

    document.addEventListener("keydown", (evento) => {
      if (evento.key === "Escape") {
        menu.classList.remove("aberto");
        menuBotao.setAttribute("aria-expanded", "false");
      }
    });
  }

  // Fechar alertas do Flask
  document.addEventListener("click", (evento) => {
    const fechar = evento.target.closest("[data-fechar]");
    if (fechar) {
      const alerta = fechar.closest(".alerta");
      if (alerta) {
        alerta.style.opacity = "0";
        alerta.style.transform = "translateY(-5px)";
        window.setTimeout(() => alerta.remove(), 180);
      }
    }
  });

  // Confirmação opcional em formulários ou links marcados com data-confirm
  document.addEventListener("submit", (evento) => {
    const formulario = evento.target.closest("form[data-confirm]");
    if (formulario && !window.confirm(formulario.dataset.confirm || "Tem certeza que deseja continuar?")) {
      evento.preventDefault();
    }
  });

  document.addEventListener("click", (evento) => {
    const link = evento.target.closest("a[data-confirm]");
    if (link && !window.confirm(link.dataset.confirm || "Tem certeza que deseja continuar?")) {
      evento.preventDefault();
    }
  });

  // Mostra/oculta senha em campos que tenham data-password-toggle
  document.querySelectorAll("[data-password-toggle]").forEach((botao) => {
    botao.addEventListener("click", () => {
      const seletor = botao.getAttribute("data-password-toggle");
      const campo = seletor ? document.querySelector(seletor) : botao.parentElement?.querySelector('input[type="password"], input[type="text"]');
      if (!campo) return;
      const mostrar = campo.type === "password";
      campo.type = mostrar ? "text" : "password";
      botao.setAttribute("aria-pressed", String(mostrar));
      botao.textContent = mostrar ? "Ocultar" : "Mostrar";
    });
  });

  // Atualiza o ano de elementos opcionais sem interferir nos templates
  document.querySelectorAll("[data-ano-atual]").forEach((elemento) => {
    elemento.textContent = String(new Date().getFullYear());
  });
})();
