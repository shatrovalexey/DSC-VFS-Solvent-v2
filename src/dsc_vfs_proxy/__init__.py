"""Плугин proxy для DSC-VFS («Ворота»).

Выносит всю прокси-логику (SOCKS5-транспорт, HTTP-прокси, SDK «Ворот») из
ядра в отдельный пакет, который подключается к ядру через реестр хуков
(`dsc_vfs_solvent.hooks`). Ставится только вместе с SDK как extra "proxy".

Использование в приложении:

    from dsc_vfs_proxy import ProxyExtension

    ext = ProxyExtension(settings)
    from dsc_vfs_solvent.hooks import hooks
    ext.register(hooks)                 # HTTP-прокси через http_open
    ext.enable_socks5()                 # (опц.) SOCKS5-транспорт «Ворот»
"""

from dsc_vfs_proxy.extension import ProxyExtension

__all__ = ["ProxyExtension"]