<?php declare(strict_types=1);

namespace Basecom\CspSplitHeader\Plugin\Model\Policy\Renderer;

use Basecom\CspSplitHeader\Model\Config;
use Basecom\CspSplitHeader\Plugin\Model\Policy\PolicyHeader;
use Laminas\Http\AbstractMessage;
use Laminas\Http\Header\ContentSecurityPolicy;
use Laminas\Http\Header\ContentSecurityPolicyReportOnly;
use Laminas\Http\Header\HeaderInterface;
use Laminas\Loader\PluginClassLoader;
use Magento\Csp\Api\Data\PolicyInterface;
use Magento\Csp\Model\CspRenderer;
use Magento\Framework\App\Response\HttpInterface as HttpResponse;
use Psr\Log\LoggerInterface;

/**
 * Plugin for Simple Policy Header
 */
class CspHeaderSplitter
{
    public function __construct(
        private readonly LoggerInterface $logger,
        private readonly Config $config,
    ) {
    }

    private const PLUGINS = [
        'contentsecuritypolicyreportonly' => ContentSecurityPolicyReportOnly::class,
        'contentsecuritypolicy'           => ContentSecurityPolicy::class,
    ];

    /**
     * Directives that fall back to a {@see FALLBACK_ONLY_DIRECTIVES} entry, and the chain a browser walks to find
     * their value (CSP Level 3, 6.1).
     *
     * Directives further down a chain (`script-src-elem`, `style-src-attr`, `fenced-frame-src`, ...) are not listed:
     * they keep falling back to a directive that is declared here, so they resolve correctly on their own.
     *
     * @var array<string, list<string>>
     */
    private const FALLBACK_CHAINS = [
        'connect-src'  => ['default-src'],
        'font-src'     => ['default-src'],
        'frame-src'    => ['child-src', 'default-src'],
        'img-src'      => ['default-src'],
        'manifest-src' => ['default-src'],
        'media-src'    => ['default-src'],
        'object-src'   => ['default-src'],
        'script-src'   => ['default-src'],
        'style-src'    => ['default-src'],
        'worker-src'   => ['child-src', 'script-src', 'default-src'],
    ];

    /**
     * Directives that govern no resource type of their own and only serve as a fallback for other directives.
     *
     * @var list<string>
     */
    private const FALLBACK_ONLY_DIRECTIVES = ['default-src', 'child-src'];

    private array $contentHeaders = [];

    /**
     * @SuppressWarnings(PHPMD.UnusedFormalParameter)
     * @param null $result
     */
    public function afterRender(
        CspRenderer $subject,
        $result,
        HttpResponse $response
    ): void {
        $headerName = $this->getHeaderName($response);
        $header = $response->getHeader($headerName);
        if (!$header instanceof HeaderInterface) {
            return;
        }

        $headerValue = $header->getFieldValue();
        $isHeaderSplittingEnabled = $this->config->isHeaderSplittingEnabled();

        $maxHeaderSize = $this->config->getMaxHeaderSize();
        $currentHeaderSize = strlen($headerValue);

        if ($isHeaderSplittingEnabled) {
            $this->registerCspHeaderPlugins($response);
            $this->splitUpCspHeaders($response, $headerName, $this->resolveFallbackDirectives($headerValue));
        } else {
            if ($maxHeaderSize >= $currentHeaderSize) {
                $response->setHeader($headerName, $headerValue, true);
            } else {
                $this->logger->error(
                    sprintf(
                        'Unable to set the CSP header. The header size of %d bytes exceeds the '.
                        'maximum size of %d bytes.',
                        $currentHeaderSize,
                        $maxHeaderSize
                    )
                );
            }
        }
    }

    /**
     * The CSP headers normally use the GenericHeader class, which does not support multi-header values.
     * The Laminas framework includes multi-value supported special classes for CSP headers.
     * With this registration we enable the usage of the special classes by registering the definitions to the
     * plugin loader class.
     */
    private function registerCspHeaderPlugins(HttpResponse $response): void
    {
        /** @var AbstractMessage $response */
        /** @var PluginClassLoader $pluginClassLoader */
        $pluginClassLoader = $response->getHeaders()->getPluginClassLoader();
        $pluginClassLoader->registerPlugins(self::PLUGINS);
    }

    /**
     * Replace fallback directives with an explicit directive per resource type.
     *
     * Every policy of a multi-header response is enforced on its own and only a resource allowed by all of them is
     * loaded. A chunk that carries `default-src` therefore also governs the resource types whose directives ended up
     * in another chunk, and blocks them:
     *
     *     Content-Security-Policy: default-src 'self';
     *     Content-Security-Policy: img-src 'self' www.example.com;
     *
     * The second policy allows images from www.example.com, the first one still blocks them because it has no
     * `img-src` of its own and falls back to `default-src`.
     *
     * Resolving the fallback chain up front and then dropping the fallback-only directives breaks that coupling.
     * Each generated directive carries exactly the value the browser would have derived from the fallback, so no
     * chunk can end up stricter than the policy as a whole, no matter how the directives are distributed.
     *
     * Two limitations come with it. A fetch directive that falls back to `default-src` but is missing from
     * {@see FALLBACK_CHAINS} ends up unrestricted, so the list has to be kept in sync with the spec. And a directive
     * that is declared next to a less specific one it would override - `script-src-elem` next to `script-src` - is
     * still cut off when the two end up in different chunks; Magento does not generate such a policy.
     */
    private function resolveFallbackDirectives(string $headerValue): string
    {
        $declared = [];
        foreach (explode(';', $headerValue) as $directive) {
            [$name, $sources] = array_pad(preg_split('/\s+/', trim($directive), 2), 2, '');
            // A directive may only be declared once per policy, browsers ignore every repetition.
            if ($name !== '' && !isset($declared[strtolower($name)])) {
                $declared[strtolower($name)] = $sources;
            }
        }

        if (!array_intersect_key($declared, array_flip(self::FALLBACK_ONLY_DIRECTIVES))) {
            return $headerValue;
        }

        $resolved = $declared;
        foreach (self::FALLBACK_CHAINS as $name => $fallbacks) {
            if (isset($declared[$name])) {
                continue;
            }

            foreach ($fallbacks as $fallback) {
                // Resolve against the declared directives only: an already resolved one would short-circuit the
                // chain, e.g. `worker-src` has to skip a resolved `child-src` and use `script-src`.
                if (isset($declared[$fallback])) {
                    $resolved[$name] = $declared[$fallback];
                    break;
                }
            }
        }

        foreach (self::FALLBACK_ONLY_DIRECTIVES as $name) {
            unset($resolved[$name]);
        }

        $directives = [];
        foreach ($resolved as $name => $sources) {
            $directives[] = rtrim($name . ' ' . $sources) . ';';
        }

        return implode(' ', $directives);
    }

    /**
     * Make sure that the CSP headers are handled as several headers ("multi-header")
     */
    private function splitUpCspHeaders(HttpResponse $response, string $headerName, string $headerValue): void
    {
        $maxHeaderSize = $this->config->getMaxHeaderSize();

        $headerParts[$i = 0] = '';

        $policyValues = explode(';', $headerValue);
        foreach ($policyValues as $policyValue) {
            $policyValue = trim($policyValue) . ';';
            $newHeaderSize = strlen($headerParts[$i]) + strlen($policyValue);

            if ($newHeaderSize <= $maxHeaderSize) {
                $headerParts[$i] .= $policyValue;

                continue;
            }

            $headerParts[++$i] = $policyValue;
            $headerSize = strlen($policyValue);
            if ($headerSize > $maxHeaderSize) {
                $this->logger->error(
                    sprintf(
                        'Unable to set the CSP header. The header size of %d bytes exceeds the '.
                        'maximum size of %d bytes.',
                        $headerSize,
                        $maxHeaderSize
                    )
                );

                return;
            }
        }

        foreach ($headerParts as $i => $headerPart) {
            $response->setHeader($headerName, $headerPart.';', $i === 0);
        }
    }

    private function getHeaderName(HttpResponse $response): string
    {
        $headerName = '';
        foreach (PolicyHeader::HEADER_NAMES as $name) {
            $headerContent = $response->getHeader($name);
            if ($headerContent) {
                $headerName = $name;
            }
        }
        return $headerName;
    }
}
