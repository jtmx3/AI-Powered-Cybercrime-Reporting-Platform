(function () {
    document.addEventListener("click", function (event) {
        var button = event.target && event.target.closest
            ? event.target.closest("[data-nav-toggle]")
            : null;
        if (!button) return;

        var targetId = button.getAttribute("data-nav-toggle");
        if (!targetId) return;

        var nav = document.getElementById(targetId);
        if (!nav) return;

        var isOpen = nav.classList.toggle("is-open");
        button.setAttribute("aria-expanded", isOpen ? "true" : "false");
    });
})();
