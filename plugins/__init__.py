try:
    from .calligraphy_action_plugin import CalligraphyRouteActionPlugin
except ImportError:
    CalligraphyRouteActionPlugin = None

if CalligraphyRouteActionPlugin is not None:
    CalligraphyRouteActionPlugin().register()
