import sys

if len(sys.argv) > 1:
    from . import core
    sys.exit(core.main())
else:
    from . import gui
    gui.main()
