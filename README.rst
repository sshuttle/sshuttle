sshuttle: where transparent proxy meets VPN meets ssh
=====================================================

sshuttle transparently routes selected network traffic from your computer
through a remote SSH server. Applications generally do not need per-application
proxy settings, and you do not need to configure a separate VPN or create an SSH
forward for every destination.

It is a good fit when:

- You have access to a remote network via ssh.

- You don't necessarily have admin access on the remote network.

- The remote network has no VPN, or only stupid/complex VPN
  protocols (IPsec, PPTP, etc). Or maybe you *are* the
  admin and you just got frustrated with the awful state of
  VPN tools.

- You don't want to create an ssh port forward for every
  single host/port on the remote network.

- You hate openssh's port forwarding because it's randomly
  slow and/or stupid.

- You can't use openssh's PermitTunnel feature because
  it's disabled by default on openssh servers; plus it does
  TCP-over-TCP, which has `terrible performance`_.

.. _terrible performance: https://sshuttle.readthedocs.io/en/stable/how-it-works.html

The client runs on Linux, FreeBSD, macOS, or `Windows <https://sshuttle.readthedocs.io/en/stable/windows.html>`_ (experimental). See the `platform requirements <https://sshuttle.readthedocs.io/en/stable/requirements.html>`_ for firewall and privilege details.

Obtaining sshuttle
------------------

Please see the documentation_.

.. _Documentation: https://sshuttle.readthedocs.io/en/stable/installation.html

Documentation
-------------
The documentation for the stable version is available at:
https://sshuttle.readthedocs.org/

The documentation for the latest development version is available at:
https://sshuttle.readthedocs.org/en/latest/


Running as a service
--------------------
Sshuttle can also be run as a service and configured using a config management system:
https://medium.com/@mike.reider/using-sshuttle-as-a-service-bec2684a65fe
