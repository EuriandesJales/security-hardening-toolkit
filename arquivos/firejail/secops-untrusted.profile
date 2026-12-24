# Perfil Firejail para binários/programas não confiáveis (secops)
include disable-common.inc
include disable-devel.inc
include disable-programs.inc
include disable-xdg.inc

caps.drop all
ipc-namespace
machine-id
nodvd
nogroups
nonewprivs
noroot
notv
nou2f
novideo
protocol unix,inet,inet6
seccomp
shell none
disable-mnt
private-tmp
private-dev
dbus-user none
dbus-system none
x11 none
